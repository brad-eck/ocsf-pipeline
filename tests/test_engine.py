"""
Tests for detection/engine.py — Phase 2 detection engine.

Four groups:
  1. Operator tests (eq, neq, contains, startswith, in, exists)
  2. Field path resolution (_get_field)
  3. ocsf_class filtering
  4. End-to-end against real sample rules + normalized sample log events
"""

from pathlib import Path

import pytest

from detection.engine import _MISSING, _get_field, evaluate, load_rules
from ingestion.reader import read_events
from normalizer.mapper import normalize

RULES_PATH = str(Path(__file__).parent.parent / "detection/rules/sample_rules.yaml")
SAMPLE_LOG = str(Path(__file__).parent.parent / "sample_logs/sample_cloudtrail.json")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _rule(op, field, value, ocsf_class=None):
    """Build a minimal rule list for a single condition."""
    rule = {
        "id": "TEST-001",
        "name": "Test Rule",
        "severity": "Low",
        "conditions": [{"field": field, "op": op, "value": value}],
        "tags": [],
    }
    if ocsf_class is not None:
        rule["ocsf_class"] = ocsf_class
    return [rule]


BASE_EVENT = {
    "class_uid": 9999,
    "status_id": 1,
    "is_mfa": False,
    "actor": {
        "user": {
            "type_id": 1,
            "name": "test-user",
        }
    },
    "api": {
        "operation": "StopLogging",
        "service": {"name": "cloudtrail.amazonaws.com"},
    },
    "notes": "contains this phrase in here",
    "prefix_field": "StartsWith-this",
    "list_field": ["alpha", "beta"],
    "nullable_field": None,
}


# ---------------------------------------------------------------------------
# Group 1: Operator tests
# ---------------------------------------------------------------------------

def test_op_eq_match():
    assert len(evaluate(BASE_EVENT, _rule("eq", "status_id", 1))) == 1

def test_op_eq_no_match():
    assert evaluate(BASE_EVENT, _rule("eq", "status_id", 2)) == []

def test_op_eq_bool_false():
    assert len(evaluate(BASE_EVENT, _rule("eq", "is_mfa", False))) == 1

def test_op_neq_match():
    assert len(evaluate(BASE_EVENT, _rule("neq", "status_id", 99))) == 1

def test_op_neq_no_match():
    assert evaluate(BASE_EVENT, _rule("neq", "status_id", 1)) == []

def test_op_contains_match():
    assert len(evaluate(BASE_EVENT, _rule("contains", "notes", "this phrase"))) == 1

def test_op_contains_no_match():
    assert evaluate(BASE_EVENT, _rule("contains", "notes", "absent")) == []

def test_op_startswith_match():
    assert len(evaluate(BASE_EVENT, _rule("startswith", "prefix_field", "StartsWith"))) == 1

def test_op_startswith_no_match():
    assert evaluate(BASE_EVENT, _rule("startswith", "prefix_field", "EndsWith")) == []

def test_op_in_match():
    assert len(evaluate(BASE_EVENT, _rule("in", "status_id", [1, 2, 3]))) == 1

def test_op_in_no_match():
    assert evaluate(BASE_EVENT, _rule("in", "status_id", [10, 20])) == []

def test_op_exists_present():
    assert len(evaluate(BASE_EVENT, _rule("exists", "is_mfa", None))) == 1

def test_op_exists_absent():
    assert evaluate(BASE_EVENT, _rule("exists", "nonexistent_field", None)) == []

def test_op_unknown_raises():
    with pytest.raises(ValueError, match="Unknown operator"):
        evaluate(BASE_EVENT, _rule("bogus_op", "status_id", 1))


# ---------------------------------------------------------------------------
# Group 2: Field path resolution
# ---------------------------------------------------------------------------

def test_get_field_top_level():
    assert _get_field({"status_id": 1}, "status_id") == 1

def test_get_field_two_levels():
    assert _get_field({"actor": {"user": {"type_id": 2}}}, "actor.user.type_id") == 2

def test_get_field_three_levels():
    event = {"api": {"service": {"name": "cloudtrail.amazonaws.com"}}}
    assert _get_field(event, "api.service.name") == "cloudtrail.amazonaws.com"

def test_get_field_missing_top_level():
    assert _get_field({}, "missing") is _MISSING

def test_get_field_missing_intermediate():
    assert _get_field({"actor": {}}, "actor.user.type_id") is _MISSING

def test_get_field_none_value_not_missing():
    # None is a valid OCSF field value (e.g. requestParameters: null)
    result = _get_field({"nullable_field": None}, "nullable_field")
    assert result is None
    assert result is not _MISSING

def test_get_field_false_value_not_missing():
    # False is a valid value for is_mfa
    result = _get_field({"is_mfa": False}, "is_mfa")
    assert result is False
    assert result is not _MISSING


# ---------------------------------------------------------------------------
# Group 3: ocsf_class filtering
# ---------------------------------------------------------------------------

def test_ocsf_class_matches_correct_class():
    event = {"class_uid": 3002, "status_id": 1}
    assert len(evaluate(event, _rule("eq", "status_id", 1, ocsf_class=[3002]))) == 1

def test_ocsf_class_skips_wrong_class():
    event = {"class_uid": 6003, "status_id": 1}
    assert evaluate(event, _rule("eq", "status_id", 1, ocsf_class=[3002])) == []

def test_ocsf_class_absent_applies_to_all():
    event = {"class_uid": 9999, "status_id": 1}
    assert len(evaluate(event, _rule("eq", "status_id", 1))) == 1

def test_ocsf_class_multi_uid():
    rule = [{
        "id": "MULTI",
        "name": "Multi-class",
        "severity": "Low",
        "ocsf_class": [3002, 6003],
        "conditions": [{"field": "status_id", "op": "eq", "value": 1}],
        "tags": [],
    }]
    assert len(evaluate({"class_uid": 3002, "status_id": 1}, rule)) == 1
    assert len(evaluate({"class_uid": 6003, "status_id": 1}, rule)) == 1
    assert evaluate({"class_uid": 3006, "status_id": 1}, rule) == []


# ---------------------------------------------------------------------------
# Group 4: End-to-end tests against sample rules + sample log events
#
# Sample log events (in order):
#   0 — ConsoleLogin, Root, MFA=Yes   → class 3002, type_id=2, is_mfa=True
#   1 — AttachUserPolicy, devops-admin → class 3006
#   2 — StopLogging, ops-engineer     → class 6003
#   3 — ConsoleLogin, contractor, MFA=No → class 3002, is_mfa=False
#   4 — CreateAccessKey, ops-engineer  → class 3006
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def rules():
    return load_rules(RULES_PATH)


@pytest.fixture(scope="module")
def normalized_events():
    events = []
    for raw in read_events(SAMPLE_LOG, source_type="cloudtrail"):
        events.append(normalize(raw, source_type="cloudtrail"))
    return events


def test_load_rules_returns_three_rules(rules):
    assert len(rules) == 3
    assert [r["id"] for r in rules] == ["CT-001", "CT-002", "CT-003"]


def test_ct001_fires_on_root_login(rules, normalized_events):
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[0], rules)]
    assert "CT-001" in rule_ids


def test_ct001_does_not_fire_on_iam_user_login(rules, normalized_events):
    # event 3: IAMUser, type_id=1
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[3], rules)]
    assert "CT-001" not in rule_ids


def test_ct002_fires_on_login_without_mfa(rules, normalized_events):
    # event 3: contractor, is_mfa=False, status_id=1
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[3], rules)]
    assert "CT-002" in rule_ids


def test_ct002_does_not_fire_when_mfa_used(rules, normalized_events):
    # event 0: Root login with MFA
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[0], rules)]
    assert "CT-002" not in rule_ids


def test_ct003_fires_on_stoplogging(rules, normalized_events):
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[2], rules)]
    assert "CT-003" in rule_ids


def test_ct003_does_not_fire_on_iam_event(rules, normalized_events):
    # event 1: AttachUserPolicy, class_uid=3006 (not 6003)
    rule_ids = [m["rule_id"] for m in evaluate(normalized_events[1], rules)]
    assert "CT-003" not in rule_ids


def test_no_detections_on_createaccesskey(rules, normalized_events):
    # event 4: CreateAccessKey — no sample rule targets this
    assert evaluate(normalized_events[4], rules) == []


def test_match_dict_shape(rules, normalized_events):
    matches = evaluate(normalized_events[0], rules)
    ct001 = next(m for m in matches if m["rule_id"] == "CT-001")
    assert set(ct001.keys()) == {"rule_id", "rule_name", "severity", "tags"}
    assert ct001["severity"] == "High"
    assert "T1078.004" in ct001["tags"]

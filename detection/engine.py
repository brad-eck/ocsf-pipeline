"""
Detection Engine: evaluates OCSF-normalized events against YAML-defined rules.

Rules are loaded from a YAML file and evaluated against the dot-notation field
paths of a normalized OCSF event. All conditions within a rule are AND'd;
rules themselves are evaluated independently (effectively OR'd).
"""

import yaml

# Sentinel for "field not present in event" — distinguishable from None and False,
# both of which are valid OCSF field values.
_MISSING = object()


def _get_field(event: dict, path: str):
    """
    Resolve a dot-notation field path into a nested event dict.

    Returns _MISSING if any key in the chain is absent or if an intermediate
    value is not a dict.
    """
    current = event
    for key in path.split("."):
        if not isinstance(current, dict) or key not in current:
            return _MISSING
        current = current[key]
    return current


def _match_condition(event: dict, condition: dict) -> bool:
    """Evaluate a single rule condition against an event."""
    actual = _get_field(event, condition["field"])
    op = condition["op"]
    rule_value = condition.get("value")

    if op == "exists":
        return actual is not _MISSING
    if actual is _MISSING:
        return False
    if op == "eq":
        return actual == rule_value
    if op == "neq":
        return actual != rule_value
    if op == "contains":
        return isinstance(actual, str) and rule_value in actual
    if op == "startswith":
        return isinstance(actual, str) and actual.startswith(rule_value)
    if op == "in":
        return actual in rule_value
    raise ValueError(f"Unknown operator: {op!r}")


def load_rules(rules_path: str) -> list[dict]:
    """Load detection rules from a YAML file."""
    with open(rules_path, "r", encoding="utf-8") as f:
        rules = yaml.safe_load(f)
    return rules if rules is not None else []


def evaluate(event: dict, rules: list[dict]) -> list[dict]:
    """
    Evaluate a normalized OCSF event against all loaded rules.

    Returns a list of match dicts for each triggered rule. Each match contains:
        rule_id, rule_name, severity, tags

    Rules with an ocsf_class list are only evaluated against events whose
    class_uid appears in that list. Rules without ocsf_class apply to all events.
    """
    matches = []
    event_class = event.get("class_uid")

    for rule in rules:
        ocsf_classes = rule.get("ocsf_class")
        if ocsf_classes and event_class not in ocsf_classes:
            continue
        if all(_match_condition(event, cond) for cond in rule.get("conditions", [])):
            matches.append({
                "rule_id": rule["id"],
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "tags": rule.get("tags", []),
            })

    return matches

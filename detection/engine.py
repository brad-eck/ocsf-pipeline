"""
Detection Engine: evaluates OCSF-normalized events against YAML-defined rules.

Phase 2 — stub only.
"""


def load_rules(rules_path: str) -> list[dict]:
    """Load detection rules from a YAML file. (Phase 2)"""
    raise NotImplementedError("Detection engine coming in Phase 2")


def evaluate(event: dict, rules: list[dict]) -> list[dict]:
    """
    Evaluate a normalized OCSF event against loaded rules.

    Returns a list of triggered rule matches.
    (Phase 2)
    """
    raise NotImplementedError("Detection engine coming in Phase 2")

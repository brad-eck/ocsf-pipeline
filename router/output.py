"""
Router / Output layer: routes normalized (and optionally flagged) OCSF events
to one or more output destinations.

Phase 3 — stub only. Planned destinations: stdout, local JSON file, webhook.
"""


def route_stdout(event: dict) -> None:
    """Print a normalized OCSF event to stdout. (Phase 3)"""
    raise NotImplementedError("Router coming in Phase 3")


def route_file(event: dict, output_path: str) -> None:
    """Append a normalized OCSF event to a newline-delimited JSON file. (Phase 3)"""
    raise NotImplementedError("Router coming in Phase 3")


def route_webhook(event: dict, url: str) -> None:
    """POST a normalized OCSF event to a webhook URL. (Phase 3)"""
    raise NotImplementedError("Router coming in Phase 3")

"""
ocsf-pipeline — entry point.

Ingests log events from a local file or directory, normalizes them to OCSF,
runs detection rules, and prints each event as JSON to stdout. Routing will
be wired in Phase 3.
"""

import argparse
import json

from ingestion.reader import read_events
from normalizer.mapper import normalize
from detection.engine import load_rules, evaluate

DEFAULT_SOURCE = "sample_logs/sample_cloudtrail.json"
DEFAULT_SOURCE_TYPE = "cloudtrail"
DEFAULT_RULES = "detection/rules/sample_rules.yaml"


def run(source: str, source_type: str, rules_path: str) -> None:
    rules = load_rules(rules_path)
    for raw_event in read_events(source, source_type=source_type):
        ocsf_event = normalize(raw_event, source_type=source_type)
        ocsf_event["detections"] = evaluate(ocsf_event, rules)
        print(json.dumps(ocsf_event, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ocsf-pipeline: normalize log events to OCSF.")
    parser.add_argument(
        "source",
        nargs="?",
        default=DEFAULT_SOURCE,
        help="Path to a JSON log file or directory (default: sample_logs/sample_cloudtrail.json)",
    )
    parser.add_argument(
        "--source-type",
        default=DEFAULT_SOURCE_TYPE,
        help="Log source format (default: cloudtrail)",
    )
    parser.add_argument(
        "--rules",
        default=DEFAULT_RULES,
        help=f"Path to YAML detection rules file (default: {DEFAULT_RULES})",
    )
    args = parser.parse_args()
    run(args.source, args.source_type, args.rules)

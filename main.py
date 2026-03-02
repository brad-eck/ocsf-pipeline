"""
ocsf-pipeline — entry point.

Ingests log events from a local file or directory, normalizes them to OCSF,
and prints each event as JSON to stdout. Detection and routing will be wired
in Phases 2 and 3.
"""

import argparse
import json
import sys

from ingestion.reader import read_events
from normalizer.mapper import normalize

DEFAULT_SOURCE = "sample_logs/sample_cloudtrail.json"
DEFAULT_SOURCE_TYPE = "cloudtrail"


def run(source: str, source_type: str) -> None:
    for raw_event in read_events(source, source_type=source_type):
        ocsf_event = normalize(raw_event, source_type=source_type)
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
    args = parser.parse_args()
    run(args.source, args.source_type)

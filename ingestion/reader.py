"""
Ingestion layer: reads JSON log events from local files or directories.

Supports multiple source formats via source_type parameter. Each source type
defines how to unwrap its JSON container format (e.g., CloudTrail uses a
top-level "Records" array; other sources may use a bare array or a single dict).
"""

import json
from pathlib import Path
from typing import Generator


def _unwrap(data: dict | list, source_type: str) -> list[dict]:
    """Extract the list of raw event records from a parsed JSON document."""
    if source_type == "cloudtrail":
        # CloudTrail wraps events in a top-level "Records" list.
        # Fall back to treating the whole document as a single event.
        if isinstance(data, dict):
            return data.get("Records", [data])
        return data  # bare array
    # Default: bare array or single event
    if isinstance(data, list):
        return data
    return [data]


def _read_file(file_path: str, source_type: str) -> Generator[dict, None, None]:
    """Yield individual event records from a single JSON file."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"File not found: {file_path}")

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    for record in _unwrap(data, source_type):
        yield record


def _read_directory(dir_path: str, source_type: str) -> Generator[dict, None, None]:
    """Yield individual event records from all *.json files in a directory."""
    path = Path(dir_path)
    if not path.is_dir():
        raise NotADirectoryError(f"Not a directory: {dir_path}")

    json_files = sorted(path.glob("*.json"))
    if not json_files:
        raise FileNotFoundError(f"No JSON files found in: {dir_path}")

    for json_file in json_files:
        yield from _read_file(str(json_file), source_type)


def read_events(source: str, source_type: str = "cloudtrail") -> Generator[dict, None, None]:
    """
    Auto-detect source path (file or directory) and yield raw event records.

    Args:
        source:      Path to a JSON file or a directory containing JSON files.
        source_type: Log source format. Determines how JSON is unwrapped.
                     Supported values: "cloudtrail" (default).

    Yields:
        Individual raw event dicts for normalization.
    """
    path = Path(source)
    if path.is_dir():
        yield from _read_directory(source, source_type)
    elif path.is_file():
        yield from _read_file(source, source_type)
    else:
        raise ValueError(f"Source path does not exist: {source}")

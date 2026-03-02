"""
OCSF Normalizer dispatcher.

Routes raw events to the appropriate source-specific normalizer based on
source_type. Each source normalizer maps its native schema to OCSF 1.1.0.

To add a new source:
  1. Create normalizer/sources/<source_name>.py with a normalize(event) function.
  2. Register it in _SOURCE_NORMALIZERS below.

OCSF spec reference: https://schema.ocsf.io/1.1.0
"""

from normalizer.sources.cloudtrail import normalize as _normalize_cloudtrail

_SOURCE_NORMALIZERS: dict = {
    "cloudtrail": _normalize_cloudtrail,
}


def normalize(event: dict, source_type: str = "cloudtrail") -> dict:
    """
    Normalize a raw event dict to OCSF.

    Args:
        event:       Raw event dict from the ingestion layer.
        source_type: Log source format. Must match a key in _SOURCE_NORMALIZERS.

    Returns:
        OCSF-normalized event dict.

    Raises:
        ValueError: If source_type is not registered.
    """
    normalizer = _SOURCE_NORMALIZERS.get(source_type)
    if normalizer is None:
        available = list(_SOURCE_NORMALIZERS)
        raise ValueError(f"Unknown source_type: {source_type!r}. Available: {available}")
    return normalizer(event)

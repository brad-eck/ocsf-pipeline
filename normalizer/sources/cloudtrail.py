"""
CloudTrail → OCSF normalizer.

Maps AWS CloudTrail events to OCSF 1.1.0 schema classes:
  ConsoleLogin events       → Authentication       (class_uid 3002)
  IAM service API calls     → IAM Change           (class_uid 3006)
  All other API calls       → API Activity         (class_uid 6003)

OCSF spec reference: https://schema.ocsf.io/1.1.0
"""

import json
from datetime import datetime, timezone

OCSF_VERSION = "1.1.0"

# ---------------------------------------------------------------------------
# Lookup tables
# ---------------------------------------------------------------------------

# CloudTrail eventName prefix → OCSF activity_id / activity_name
_ACTIVITY_PREFIX_MAP: list[tuple[str, int, str]] = [
    ("Create", 1, "Create"),
    ("Put", 3, "Update"),
    ("Update", 3, "Update"),
    ("Modify", 3, "Update"),
    ("Enable", 3, "Update"),
    ("Disable", 3, "Update"),
    ("Stop", 3, "Update"),
    ("Start", 3, "Update"),
    ("Get", 2, "Read"),
    ("Describe", 2, "Read"),
    ("List", 2, "Read"),
    ("Delete", 4, "Delete"),
    ("Remove", 4, "Delete"),
    ("Detach", 4, "Delete"),
    ("Deregister", 4, "Delete"),
]

# CloudTrail userIdentity.type → OCSF user type_id / type
_USER_TYPE_MAP: dict[str, dict] = {
    "Root":          {"type_id": 2, "type": "Admin"},
    "IAMUser":       {"type_id": 1, "type": "User"},
    "AssumedRole":   {"type_id": 99, "type": "Other"},
    "FederatedUser": {"type_id": 99, "type": "Other"},
    "SAMLUser":      {"type_id": 99, "type": "Other"},
    "WebIdentityUser": {"type_id": 99, "type": "Other"},
    "AWSService":    {"type_id": 3, "type": "System"},
    "AWSAccount":    {"type_id": 3, "type": "System"},
}

# IAM API calls routed to class_uid 3006 (IAM Change)
_IAM_EVENT_NAMES: frozenset[str] = frozenset({
    "CreateUser", "DeleteUser", "UpdateUser",
    "CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey",
    "AttachUserPolicy", "DetachUserPolicy", "PutUserPolicy", "DeleteUserPolicy",
    "AttachRolePolicy", "DetachRolePolicy", "PutRolePolicy", "DeleteRolePolicy",
    "AttachGroupPolicy", "DetachGroupPolicy", "PutGroupPolicy", "DeleteGroupPolicy",
    "CreateRole", "DeleteRole", "UpdateRole",
    "CreateGroup", "DeleteGroup", "UpdateGroup",
    "AddUserToGroup", "RemoveUserFromGroup",
    "CreateLoginProfile", "DeleteLoginProfile", "UpdateLoginProfile",
})

# Login events routed to class_uid 3002 (Authentication)
_LOGIN_EVENT_NAMES: frozenset[str] = frozenset({"ConsoleLogin"})


# ---------------------------------------------------------------------------
# Shared field builders
# ---------------------------------------------------------------------------

def _epoch_ms(event_time: str) -> int:
    """Convert ISO 8601 timestamp to epoch milliseconds."""
    dt = datetime.fromisoformat(event_time.replace("Z", "+00:00"))
    return int(dt.timestamp() * 1000)


def _activity(event_name: str) -> tuple[int, str]:
    """Return (activity_id, activity_name) for a CloudTrail eventName."""
    for prefix, aid, aname in _ACTIVITY_PREFIX_MAP:
        if event_name.startswith(prefix):
            return aid, aname
    return 99, "Other"


def _user_type(identity_type: str) -> dict:
    return _USER_TYPE_MAP.get(identity_type, {"type_id": 0, "type": "Unknown"})


def _actor(user_identity: dict) -> dict:
    """Build OCSF Actor from CloudTrail userIdentity."""
    uid_type = user_identity.get("type", "Unknown")
    actor: dict = {
        "user": {
            **_user_type(uid_type),
            # Prefer human-readable name; fall back to ARN then principalId
            "name": (
                user_identity.get("userName")
                or user_identity.get("arn")
                or user_identity.get("principalId", "unknown")
            ),
            "uid": user_identity.get("principalId", ""),
            "account": {"uid": user_identity.get("accountId", "")},
        }
    }

    # Enrich with session context for role-assumed identities
    if uid_type == "AssumedRole" and "sessionContext" in user_identity:
        attrs = user_identity["sessionContext"].get("attributes", {})
        actor["session"] = {
            "uid": user_identity.get("principalId", ""),
            "issuer": user_identity.get("arn", ""),
            "is_mfa": attrs.get("mfaAuthenticated") == "true",
        }

    return actor


def _metadata(event: dict) -> dict:
    return {
        "version": OCSF_VERSION,
        "product": {
            "name": "AWS CloudTrail",
            "vendor_name": "Amazon Web Services",
            "feature": {"name": event.get("eventSource", "cloudtrail.amazonaws.com")},
        },
        "uid": event.get("eventID", ""),
        "original_time": event.get("eventTime", ""),
    }


def _cloud(event: dict) -> dict:
    return {
        "provider": "AWS",
        "region": event.get("awsRegion", ""),
        "account": {"uid": event.get("userIdentity", {}).get("accountId", "")},
    }


def _src_endpoint(event: dict) -> dict:
    return {"ip": event.get("sourceIPAddress", "")}


def _status(event: dict) -> tuple[int, str]:
    """Map presence of errorCode to OCSF status."""
    if event.get("errorCode"):
        return 2, "Failure"
    return 1, "Success"


def _severity(event: dict) -> tuple[int, str]:
    """
    Assign OCSF severity based on event semantics.

    High-impact events (trail deletion, auth failures, privilege escalation)
    are promoted to Medium; everything else is Informational.
    """
    event_name = event.get("eventName", "")
    error_code = event.get("errorCode", "")

    high_impact = {"StopLogging", "DeleteTrail", "DeleteUser", "DeleteRole",
                   "DeleteAccessKey", "AttachUserPolicy", "AttachRolePolicy"}

    if error_code in {"AccessDenied", "UnauthorizedOperation"}:
        return 3, "Medium"
    if event_name in high_impact:
        return 3, "Medium"
    return 1, "Informational"


def _api_block(event: dict) -> dict:
    """Build the OCSF api object for API-based events."""
    return {
        "service": {"name": event.get("eventSource", "")},
        "operation": event.get("eventName", ""),
        "version": event.get("eventVersion", ""),
        "request": {
            "uid": event.get("requestID", ""),
            "data": event.get("requestParameters"),
        },
        "response": {
            "code": 200 if not event.get("errorCode") else 400,
            "error": event.get("errorCode"),
            "error_message": event.get("errorMessage"),
            "data": event.get("responseElements"),
        },
    }


# ---------------------------------------------------------------------------
# Class-specific mappers
# ---------------------------------------------------------------------------

def map_to_authentication(event: dict) -> dict:
    """
    Map a CloudTrail ConsoleLogin event to OCSF Authentication (class_uid 3002).

    Key fields populated:
      is_mfa     ← additionalEventData.MFAUsed
      status     ← responseElements.ConsoleLogin
      user       ← userIdentity (top-level, not nested under actor, per OCSF spec)
    """
    additional = event.get("additionalEventData") or {}
    response = event.get("responseElements") or {}
    user_identity = event.get("userIdentity", {})

    login_result = response.get("ConsoleLogin", "")
    status_id, status = (1, "Success") if login_result == "Success" else (2, "Failure")
    is_mfa = additional.get("MFAUsed", "No") == "Yes"

    return {
        "class_uid": 3002,
        "class_name": "Authentication",
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "activity_id": 1,
        "activity_name": "Logon",
        "time": _epoch_ms(event["eventTime"]),
        "metadata": _metadata(event),
        "severity_id": 1,
        "severity": "Informational",
        "status_id": status_id,
        "status": status,
        "is_mfa": is_mfa,
        "auth_protocol_id": 99,
        "auth_protocol": "AWS Console",
        "actor": _actor(user_identity),
        # OCSF Authentication carries a top-level `user` for the subject of auth
        "user": {
            **_user_type(user_identity.get("type", "")),
            "name": (
                user_identity.get("userName")
                or user_identity.get("arn")
                or user_identity.get("principalId", "unknown")
            ),
            "uid": user_identity.get("principalId", ""),
            "account": {"uid": user_identity.get("accountId", "")},
        },
        "src_endpoint": _src_endpoint(event),
        "http_request": {
            "user_agent": event.get("userAgent", ""),
            "url": additional.get("LoginTo", ""),
        },
        "cloud": _cloud(event),
        "raw_data": json.dumps(event),
    }


def map_to_iam_change(event: dict) -> dict:
    """
    Map a CloudTrail IAM API event to OCSF IAM Change (class_uid 3006).

    Covers user/role/group/key/policy lifecycle operations sourced from
    iam.amazonaws.com.
    """
    activity_id, activity_name = _activity(event.get("eventName", ""))
    status_id, status = _status(event)
    severity_id, severity = _severity(event)

    return {
        "class_uid": 3006,
        "class_name": "IAM Change",
        "category_uid": 3,
        "category_name": "Identity & Access Management",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "time": _epoch_ms(event["eventTime"]),
        "metadata": _metadata(event),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "actor": _actor(event.get("userIdentity", {})),
        "api": _api_block(event),
        "src_endpoint": _src_endpoint(event),
        "cloud": _cloud(event),
        "raw_data": json.dumps(event),
    }


def map_to_api_activity(event: dict) -> dict:
    """
    Map a CloudTrail API event to OCSF API Activity (class_uid 6003).

    Catch-all for non-IAM, non-login API calls (e.g., StopLogging, EC2, S3).
    """
    activity_id, activity_name = _activity(event.get("eventName", ""))
    status_id, status = _status(event)
    severity_id, severity = _severity(event)

    return {
        "class_uid": 6003,
        "class_name": "API Activity",
        "category_uid": 6,
        "category_name": "Application Activity",
        "activity_id": activity_id,
        "activity_name": activity_name,
        "time": _epoch_ms(event["eventTime"]),
        "metadata": _metadata(event),
        "severity_id": severity_id,
        "severity": severity,
        "status_id": status_id,
        "status": status,
        "actor": _actor(event.get("userIdentity", {})),
        "api": _api_block(event),
        "src_endpoint": _src_endpoint(event),
        "cloud": _cloud(event),
        "raw_data": json.dumps(event),
    }


# ---------------------------------------------------------------------------
# Source entry point
# ---------------------------------------------------------------------------

def normalize(event: dict) -> dict:
    """
    Route a raw CloudTrail event to the appropriate OCSF class mapper.

    Returns:
        An OCSF-normalized event dict with class_uid, all required fields,
        and the original event preserved in raw_data.
    """
    event_name = event.get("eventName", "")
    event_source = event.get("eventSource", "")

    if event_name in _LOGIN_EVENT_NAMES:
        return map_to_authentication(event)
    if event_name in _IAM_EVENT_NAMES or event_source == "iam.amazonaws.com":
        return map_to_iam_change(event)
    return map_to_api_activity(event)

# ocsf-pipeline

A Python pipeline that ingests security log events, normalizes them to the
[Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io) v1.1.0,
runs detection rules against them, and routes flagged events to output
destinations.

Built as a portfolio project demonstrating skills in security data engineering,
OCSF normalization, and detection-as-code — areas central to composable SIEM
platforms.

**Supported sources:** AWS CloudTrail (Phase 1). Additional sources can be
added by implementing a normalizer under `normalizer/sources/` and registering
it in `normalizer/mapper.py`.

---

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [OCSF Mapping](#ocsf-mapping)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Sample Log Events](#sample-log-events)
- [Detection Rules](#detection-rules)
- [Development Phases](#development-phases)

---

## Overview

This pipeline transforms raw security log events into OCSF-normalized events,
making them schema-consistent and interoperable with any OCSF-aware SIEM or
analytics platform.

**Why OCSF?**
OCSF is an open standard (backed by AWS, Splunk, CrowdStrike, and others) that
defines a common schema for security telemetry. Normalizing to OCSF means
detection rules, queries, and dashboards can be written once and applied to
data from any source.

**Current status: Phase 2 complete.**
Ingestion, OCSF normalization, and YAML-based detection are fully implemented
for AWS CloudTrail. Routing (Phase 3) is stubbed and ready to build.

---

## Architecture

```
Log Events (local JSON)
         │
         ▼
 ┌───────────────┐
 │   Ingestion   │  ingestion/reader.py
 │    reader     │  Reads .json files or directories, yields raw event dicts
 └───────┬───────┘
         │
         ▼
 ┌───────────────┐
 │  Normalizer   │  normalizer/mapper.py  (dispatcher)
 │    mapper     │  Routes events to the source-specific OCSF normalizer,
 │               │  builds fully-populated OCSF event dicts
 └───────┬───────┘
         │  normalizer/sources/cloudtrail.py  (CloudTrail → OCSF)
         │  normalizer/sources/<source>.py    (future sources)
         ▼
 ┌───────────────┐
 │   Detection   │  detection/engine.py
 │    Engine     │  Evaluates OCSF events against YAML-defined rules,
 │               │  annotates matches with rule metadata and MITRE tags
 └───────┬───────┘
         │
         ▼
 ┌───────────────┐
 │    Router     │  router/output.py  [Phase 3 — stub]
 │    output     │  Sends events to stdout, NDJSON file, or webhook
 └───────────────┘
```

---

## Project Structure

```
ocsf-pipeline/
├── ingestion/
│   ├── __init__.py
│   └── reader.py                   # File and directory ingestion
├── normalizer/
│   ├── __init__.py
│   ├── mapper.py                   # Source-type dispatcher
│   └── sources/
│       ├── __init__.py
│       └── cloudtrail.py           # CloudTrail → OCSF field mapping
├── detection/
│   ├── __init__.py
│   ├── engine.py                   # Rule evaluation engine
│   └── rules/
│       └── sample_rules.yaml       # YAML detection rules
├── router/
│   ├── __init__.py
│   └── output.py                   # Output destinations (Phase 3)
├── sample_logs/
│   └── sample_cloudtrail.json      # 5 synthetic CloudTrail events
├── main.py                         # Pipeline entry point
├── requirements.txt
└── README.md
```

---

## OCSF Mapping

### CloudTrail source

Events are routed to one of three OCSF classes based on the CloudTrail
`eventName` and `eventSource`:

| CloudTrail event type | OCSF class | class_uid | category_uid |
|---|---|---|---|
| `ConsoleLogin` | Authentication | 3002 | 3 — Identity & Access Management |
| IAM API calls (`iam.amazonaws.com`) | IAM Change | 3006 | 3 — Identity & Access Management |
| All other API calls | API Activity | 6003 | 6 — Application Activity |

### Field mapping reference

#### Common fields (all classes)

| OCSF field | CloudTrail source |
|---|---|
| `time` | `eventTime` (converted to epoch milliseconds) |
| `metadata.uid` | `eventID` |
| `metadata.original_time` | `eventTime` |
| `metadata.product.name` | `"AWS CloudTrail"` (static) |
| `metadata.product.feature.name` | `eventSource` |
| `actor.user.name` | `userIdentity.userName` → `arn` → `principalId` |
| `actor.user.uid` | `userIdentity.principalId` |
| `actor.user.type_id` | `userIdentity.type` (see table below) |
| `actor.user.account.uid` | `userIdentity.accountId` |
| `src_endpoint.ip` | `sourceIPAddress` |
| `cloud.provider` | `"AWS"` (static) |
| `cloud.region` | `awsRegion` |
| `cloud.account.uid` | `userIdentity.accountId` |
| `status_id` / `status` | `errorCode` present → Failure(2), else Success(1) |
| `raw_data` | Full original event as a JSON string |

#### `actor.user.type_id` mapping

| CloudTrail `userIdentity.type` | OCSF `type_id` | OCSF `type` |
|---|---|---|
| `Root` | 2 | Admin |
| `IAMUser` | 1 | User |
| `AssumedRole` | 99 | Other |
| `FederatedUser` | 99 | Other |
| `AWSService` | 3 | System |
| `AWSAccount` | 3 | System |

#### `activity_id` mapping (API Activity & IAM Change)

Derived from the prefix of `eventName`:

| `eventName` prefix | `activity_id` | `activity_name` |
|---|---|---|
| `Create` | 1 | Create |
| `Get`, `Describe`, `List` | 2 | Read |
| `Put`, `Update`, `Modify`, `Enable`, `Disable`, `Stop`, `Start` | 3 | Update |
| `Delete`, `Remove`, `Detach`, `Deregister` | 4 | Delete |
| _(no match)_ | 99 | Other |

#### Severity assignment

| Condition | `severity_id` | `severity` |
|---|---|---|
| `errorCode` is `AccessDenied` or `UnauthorizedOperation` | 3 | Medium |
| `eventName` in high-impact set¹ | 3 | Medium |
| All other events | 1 | Informational |

¹ High-impact events: `StopLogging`, `DeleteTrail`, `DeleteUser`, `DeleteRole`,
`DeleteAccessKey`, `AttachUserPolicy`, `AttachRolePolicy`

#### Authentication-specific fields (class_uid 3002)

| OCSF field | CloudTrail source |
|---|---|
| `is_mfa` | `additionalEventData.MFAUsed == "Yes"` |
| `status` | `responseElements.ConsoleLogin` |
| `http_request.user_agent` | `userAgent` |
| `http_request.url` | `additionalEventData.LoginTo` |
| `user` (top-level) | `userIdentity` (duplicated per OCSF Authentication spec) |

#### API fields (class_uid 3006 and 6003)

| OCSF field | CloudTrail source |
|---|---|
| `api.service.name` | `eventSource` |
| `api.operation` | `eventName` |
| `api.version` | `eventVersion` |
| `api.request.uid` | `requestID` |
| `api.request.data` | `requestParameters` |
| `api.response.code` | `200` (success) or `400` (error) |
| `api.response.error` | `errorCode` |
| `api.response.error_message` | `errorMessage` |
| `api.response.data` | `responseElements` |

---

## Quick Start

**Dependencies:** Python 3.10+ and `pyyaml` (`pip install pyyaml`).

**Clone and run:**

```bash
git clone <repo-url>
cd ocsf-pipeline
pip install -r requirements.txt
python3 main.py
```

This reads `sample_logs/sample_cloudtrail.json`, normalizes all 5 events to
OCSF, evaluates the detection rules, and prints each event as JSON to stdout.
Events that trigger rules include a `detections` field with rule metadata.

---

## Usage

### Run against the included sample logs

```bash
python3 main.py
```

### Run against a specific file

```bash
python3 main.py path/to/events.json
```

### Run against a directory of log files

```bash
python3 main.py path/to/logs/
```

All `.json` files in the directory are processed in sorted filename order.

### Specify the log source type

```bash
python3 main.py path/to/events.json --source-type cloudtrail
```

`--source-type` defaults to `cloudtrail`. As new sources are added, their
registered names will be valid values here.

### Use a custom rules file

```bash
python3 main.py --rules path/to/rules.yaml
```

`--rules` defaults to `detection/rules/sample_rules.yaml`.

### Filter output with `jq`

Pretty-print only Authentication events:

```bash
python3 main.py | jq 'select(.class_uid == 3002)'
```

Show only events where MFA was not used:

```bash
python3 main.py | jq 'select(.is_mfa == false)'
```

Extract actor name and operation for all IAM changes:

```bash
python3 main.py | jq 'select(.class_uid == 3006) | {actor: .actor.user.name, op: .api.operation}'
```

Show all Medium-severity events:

```bash
python3 main.py | jq 'select(.severity == "Medium")'
```

Show only events that triggered a detection rule:

```bash
python3 main.py | jq 'select(.detections | length > 0)'
```

Show rule ID, severity, and actor for each alert:

```bash
python3 main.py | jq 'select(.detections | length > 0) | {actor: .actor.user.name, detections: .detections}'
```

Save normalized output to a file:

```bash
python3 main.py > normalized_events.ndjson
```

### Use the normalizer as a library

```python
from ingestion.reader import read_events
from normalizer.mapper import normalize

for raw_event in read_events("sample_logs/sample_cloudtrail.json", source_type="cloudtrail"):
    ocsf_event = normalize(raw_event, source_type="cloudtrail")
    print(ocsf_event["class_name"], ocsf_event["actor"]["user"]["name"])
```

---

## Sample Log Events

`sample_logs/sample_cloudtrail.json` contains five synthetic CloudTrail events
covering common high-signal scenarios:

| # | `eventName` | Identity | Notable detail | → OCSF class |
|---|---|---|---|---|
| 1 | `ConsoleLogin` | Root | MFA used | Authentication (3002) |
| 2 | `AttachUserPolicy` | IAMUser `devops-admin` | Attaches `AdministratorAccess` to `junior-dev` | IAM Change (3006) |
| 3 | `StopLogging` | IAMUser `ops-engineer` | Disables the main trail | API Activity (6003) |
| 4 | `ConsoleLogin` | IAMUser `contractor-jsmith` | **No MFA** | Authentication (3002) |
| 5 | `CreateAccessKey` | IAMUser `ops-engineer` | Creates key for `ci-deploy-user` | IAM Change (3006) |

All events use RFC 5737 / RFC 3849 reserved IP ranges (`203.0.113.0/24`,
`198.51.100.0/24`) and placeholder AWS account/key IDs — safe for public
repositories.

---

## Detection Rules

Detection rules are defined in YAML and stored in `detection/rules/`. The
engine evaluates normalized OCSF fields, so rules are source-agnostic — the
same rule works regardless of whether the event came from CloudTrail, a CSPM
tool, or any other OCSF producer.

**Rule schema:**

```yaml
- id: CT-001
  name: Root Account Console Login
  description: Detects any AWS Console login using the root account.
  severity: High
  ocsf_class: [3002]        # Only evaluated against Authentication events
  conditions:
    - field: actor.user.type_id
      op: eq
      value: 2              # Admin (Root)
    - field: activity_id
      op: eq
      value: 1              # Logon
  tags: [T1078.004, initial-access]
```

Rules use dot-notation field paths into the normalized OCSF event. Conditions
within a rule are AND-logic; multiple rules are evaluated independently (OR).
Omitting `ocsf_class` applies the rule to all event classes.

**Supported operators:** `eq`, `neq`, `contains`, `startswith`, `in`, `exists`

**Match output:** triggered rules are attached to the event as a `detections`
list, each entry containing `rule_id`, `rule_name`, `severity`, and `tags`.

`detection/rules/sample_rules.yaml` includes three active rules:
- **CT-001** (High) — Root account console login
- **CT-002** (Medium) — Console login without MFA
- **CT-003** (High) — CloudTrail logging disabled

---

## Adding a New Source

1. Create `normalizer/sources/<source_name>.py` with a `normalize(event: dict) -> dict` function.
2. Register it in `normalizer/mapper.py`:
   ```python
   from normalizer.sources.<source_name> import normalize as _normalize_<source_name>

   _SOURCE_NORMALIZERS = {
       "cloudtrail": _normalize_cloudtrail,
       "<source_name>": _normalize_<source_name>,
   }
   ```
3. If the source uses a non-standard JSON container format, add an `_unwrap` branch in `ingestion/reader.py`.
4. Run with `--source-type <source_name>`.

---

## Development Phases

### Phase 1 — Ingestion & Normalization ✅
- Source-agnostic ingestion with pluggable source-type unwrapping
- OCSF normalization for Authentication (3002), IAM Change (3006), API Activity (6003) via CloudTrail source
- Synthetic sample logs covering 5 high-signal event types
- Severity and status mapping

### Phase 2 — Detection Engine ✅
- YAML rule loader (`pyyaml`)
- OCSF field path evaluation with dot-notation
- Supported operators: `eq`, `neq`, `contains`, `startswith`, `in`, `exists`
- Rule match annotations attached to output events as `detections`
- MITRE ATT&CK tagging

### Phase 3 — Routing & Infrastructure (planned)
- Output destinations: stdout (pretty/NDJSON), local file append, HTTP webhook
- Additional source ingestion support (`boto3` for S3, etc.)
- Docker containerization
- Optional: scheduled polling, SQS trigger

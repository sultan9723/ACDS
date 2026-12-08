# SOC email ingestion handoff

Date: 2026-11-03
Scope: authenticated, bounded JSON email batch ingestion into the existing phishing investigation workflow.

## Architecture decision

The canonical path is:

`POST /api/v1/threats/investigations/import` → `EmailBatchImportRequest` validation → `PhishingInvestigationService.import_batch` → existing `PhishingInvestigationService.submit` → existing `agents.OrchestratorAgent` detector/evidence pipeline → existing `PhishingInvestigationStore` case persistence → existing case audit history.

The legacy `/api/v1/threats/scan/batch` remains unchanged for compatibility. It returns transient orchestrator output and is not the new import path because it does not persist investigations or import status.

Processing is synchronous and bounded. The endpoint does not create background tasks. A completed import is idempotent by `import_id`; a record uses a namespaced deterministic event identity, so retries do not run completed detection again. An import left in `processing` is visible through the import status route and can be explicitly resumed after stale leases; this does not claim exactly-once detector execution across crashes.

## Versioned format

Schema version `1.0` accepts metadata and text only. The server rejects unknown fields, including attachments. It never executes attachments, renders HTML, fetches URLs, or performs external delivery.

```json
{
  "schema_version": "1.0",
  "import_id": "demo-json-import-001",
  "source": "customer-json",
  "provenance": {"format": "acds.email.batch", "file_name": "inert-example.json"},
  "records": [
    {
      "source_record_id": "mail-001",
      "event_time": "2026-01-01T12:00:00Z",
      "sender": "notice@example.test",
      "recipient": "analyst@example.test",
      "subject": "Verify account",
      "content": "Please verify your password.",
      "metadata": {"folder": "inbox"}
    }
  ]
}
```

Persisted events retain `schema_version`, source record ID, source namespace,
source, event time, ingestion time, metadata/provenance, and actor-derived
case ownership/audit identity. The namespace is `<source>::json_batch`, and
record event IDs are deterministic within that namespace.

## Limits and validation

- Request body: 2 MiB (`MAX_IMPORT_BYTES`); checked before JSON parsing/model processing.
- Records per request: 100 (`MAX_IMPORT_RECORDS`).
- `import_id`: 1–200 characters.
- `source`: 1–128 characters.
- `source_record_id`: 1–200 characters.
- Sender/recipient: at most 512 characters each.
- Subject: at most 10,000 characters.
- Content: 1–100,000 characters.
- Metadata/provenance: at most 32 entries; keys at most 128 and values at most 512 characters.
- Entire request is validated before any record is processed.
- Invalid timestamps, malformed JSON, unknown fields, attachments, and oversized requests are rejected with visible `422`/`413` responses.
- Only `admin` and `analyst` roles may import. Identity comes from the JWT; request data cannot override the submitting actor.

## Persistence and outcomes

Mongo uses the existing durable application connection and an indexed
`phishing_investigation_imports` collection with unique `import_id`. Import
records persist `processing`, `completed`, or `partial` status, summary counts,
per-record outcomes, case/event IDs, provenance, submitting actor, and audit
entries (`import_submitted`, `import_completed`). Existing case uniqueness and
idempotency are reused. A same-import changed payload returns `409`; a changed
payload for an already-used namespaced source record is a per-record `conflict`
outcome in a partial import and does not rerun detection.

Outcomes are `completed`, `duplicate`, `conflict`, or `failed`. Detection
failures remain persisted as `detection_failed`; they are never counted as
safe. Response approval and simulated execution remain behind the existing
case decision/approval gates.

The explicitly selected local persistence mode uses the same existing case
store file with an `imports` section for development tests. The default mode
remains Mongo; the service does not silently fall back to local storage.

## Exact verification commands and results

All commands ran locally in `C:\ACDS`. No Docker, deployment, README access,
credential output, data deletion, or runtime-data cleanup was performed.

```text
python -m py_compile backend/services/phishing_investigation_service.py
=> passed

python -m py_compile backend/api/routes/threats.py
=> passed

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py
=> 19 passed, 6 warnings in 5.14s
```

Focused API coverage included unauthenticated and unauthorized import,
valid exact payload, malformed timestamp, 101-record limit, 2 MiB byte limit,
idempotent retry, changed import payload conflict, changed source-record
content conflict, provenance/source identity persistence, partial detector
failure, failed-not-safe state, and import audit outcomes.

```text
$env:PYTHONPATH='backend'; pytest -q backend/tests
=> 146 passed, 7 skipped, 14 warnings in 15.61s

node frontend/tests/credential-stuffing-demo.test.cjs
node frontend/tests/dashboard-metrics.test.cjs
node frontend/tests/malware-demo-ui.test.cjs
node frontend/tests/phishing-case-queue-rendered.test.cjs
node frontend/tests/phishing-email-import-rendered.test.cjs
node frontend/tests/phishing-investigation-ui.test.cjs
node frontend/tests/ransomware-demo-ui.test.cjs
=> 15 rendered/wiring checks passed in total

cd frontend; npm.cmd run lint
=> passed with zero ESLint findings

cd frontend; npm.cmd run build
=> passed; existing Browserslist staleness and large-chunk warnings remain
```

Authenticated isolated Mongo verification used existing local
`MONGO_INITDB_ROOT_USERNAME`/`MONGO_INITDB_ROOT_PASSWORD` values in memory,
constructed a URI with `authSource=admin`, and passed it through the existing
`ACDS_MONGO_TEST_URI` fixture variable. The URI and credentials were not
printed. A unique `acds_acceptance_<guid>` database was checked against `acds`
and the configured application database before the run.

```text
ACDS_MONGO_ACCEPTANCE=1
ACDS_MONGO_TEST_URI=<in-memory authenticated localhost URI with authSource=admin>
ACDS_MONGO_TEST_DB=acds_acceptance_<guid>
PYTHONPATH=backend
pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
=> authenticated isolated access succeeded
=> 6 passed, 2 warnings in 30.55s
```

The six Mongo tests covered unique indexes, fresh-process reload, duplicate
submissions, same-event conflicts, independent-process assignment and
response races, failure consistency, and import status/results/idempotency.
The database and unique fixture collections were intentionally left intact
for inspection. This verifies fresh-process reload, not Mongo restart or
crash recovery.

## Frontend behavior

`EmailBatchImportPanel` provides an inert example, JSON preview, valid/invalid
counts, visible errors, synchronous import results, duplicate/conflict/failed
counts, and links to persisted cases. Failed records are explicitly labeled
not safe. The rendered tests use React server rendering plus component state
inputs/parser callbacks; they are not browser click-through or live API tests.

## Limitations and unverified checks

- Processing is synchronous; a process crash after reservation can leave an
  import in `processing`, and there is no resume/reconciliation worker.
- Import status/results are not a tamper-proof audit log. Existing audit
  semantics are retained and do not claim tamper resistance.
- Mongo acceptance used an isolated authenticated local database but did not
  restart Mongo or test crash recovery, backup/restore, or production load.
- Browser click-through, Docker runtime, external mailbox integrations,
  external URL handling, training, and production readiness were not claimed.
- Existing backend warnings remain, including dependency/model-version and
  unrelated pytest warnings.

# SOC phishing reliability handoff

Date: 2026-11-03  
Branch: `demo/recruiter-verification`  
Commit inspected: `956ebf0 chore: close local demo acceptance`

## Reliability findings and changes

The canonical path remains `POST /api/v1/threats/investigations` →
`PhishingInvestigationService.submit` → the existing
`OrchestratorAgent.process_email` detector/explainability pipeline →
`PhishingInvestigationStore`. No third phishing implementation was added.

The prior `backend/tests/test_api_endpoints.py` hang was caused by that file
being a live-server `requests` script with a default localhost URL and no
request timeout. It could wait on a server that was not running. It is now an
explicit environment-dependent integration module: it requires
`ACDS_API_BASE_URL` and `ACDS_API_TOKEN`, applies a five-second default timeout,
sends bearer authentication, and fails actual request errors instead of
returning a false-success `None`. With no live server/token configured here,
`pytest -q backend/tests/test_api_endpoints.py` reports `1 skipped in 0.05s`.
The aggregate suite completed and did not reproduce the hang.

Two idempotency defects were corrected. A missing source event time is now
stored as `null` while `ingested_at` records receipt time, so retries do not
change their comparison material. Actor-specific provenance is not part of
payload equivalence; actor identity remains recorded on the owner and audit
entries. The service now checks an existing event against the submitted event
before returning it, so the same key with a different payload returns a
conflict. Mongo uses unique indexes on `event.event_id` and `case_id`, with a
duplicate-key recovery path; local mode is protected by its local lock.

Approval and execution transitions use the expected current status. Mongo
uses an atomic `update_one` filter containing that status. The local mode uses
the same service lock and persisted state check. Focused concurrent tests show
one winner and one conflict/invalid-transition outcome, with one persisted
approval/execution record. This is at-most-one recorded simulated execution,
not exactly-once external execution. A process crash after a durable state
write and before a response is observed can still require reconciliation;
there is no external side effect in this slice.

Persistence mode is explicit through
`PHISHING_INVESTIGATION_PERSISTENCE_MODE` (`mongo` by default, or explicitly
`local` for development). Mongo unavailability raises `503` for affected API
writes/reads; the service does not silently write local JSON. The local file is
created only when local mode is explicitly selected. A focused failure test
also verifies that a failed case update does not persist its in-memory audit or
decision changes.

## Role and identity checks

| Action | Authenticated user | Analyst/admin | Identity source |
|---|---:|---:|---|
| Submit investigation | yes | yes | JWT dependency |
| Read a case | yes, single-organization scope | yes | JWT dependency |
| Assign/transfer owner | not implemented | not implemented | Owner is set from submitting JWT |
| Analyst classification | yes in current single-org slice | yes | JWT dependency; no body actor field |
| Approve/reject response | no | yes | JWT role from dependency |
| Execute simulated response | no | yes | JWT role from dependency |

The older review request still accepts an `analyst` compatibility field, but
the route uses the token-derived email for the persisted review. New case
decision, approval, and execution audit entries use token-derived actor
records. Request bodies cannot override those identities. There is no
tenant-level authorization model; the slice is intentionally single-org.

## Exact verification performed

All commands were run in `C:\ACDS`; no Docker command, browser automation, or
restart was performed.

```text
$env:PYTHONPATH='backend'; pytest -vv backend/tests --maxfail=1
=> 139 passed, 1 skipped, 14 warnings in 20.41s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py
=> 12 passed, 6 warnings in 10.56s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_api_endpoints.py
=> 1 skipped in 0.05s (no live server/token configured; intentional environment gate)

$env:PYTHONPATH='backend'; $env:ACDS_API_BASE_URL='http://127.0.0.1:9/api/v1';
$env:ACDS_API_TOKEN='diagnostic-token'; $env:ACDS_API_TIMEOUT_SECONDS='0.2';
pytest -q backend/tests/test_api_endpoints.py
=> 5 failed in 2.35s with bounded ConnectTimeout failures. This was a
   diagnostic against an unavailable port, not a product regression result.

python -m py_compile backend/services/phishing_investigation_service.py backend/tests/test_phishing_investigation_slice.py
=> passed

python -c "import importlib.metadata as m; print('bcrypt',m.version('bcrypt')); print('fastapi',m.version('fastapi')); print('httpx',m.version('httpx')); print('starlette',m.version('starlette'))"
=> bcrypt 4.3.0; fastapi 0.104.1; httpx 0.27.2; starlette 0.27.0

pip check
=> non-zero: unrelated environment conflicts for langchain-core/langgraph,
   mcp, pydantic-settings, and sse-starlette. No dependency was changed.

cd frontend; npm.cmd run lint
=> passed, zero ESLint findings

cd frontend; Get-ChildItem tests -Filter '*.cjs' | ForEach-Object { node $_.FullName }
=> credential stuffing passed; dashboard 4 passed; malware passed;
   phishing 2 passed; ransomware passed

cd frontend; npm.cmd run build
=> passed; Vite warned about nine-month-old Browserslist data and a
   979 kB minified JavaScript chunk
```

The focused backend tests cover the exact FastAPI JSON submission shape,
unauthenticated rejection, user-role approval rejection, detector execution,
heuristic/ML mode reporting, evidence reload, failed detection semantics,
missing-case 404, duplicate key conflict, real nested BSON `ObjectId`
conversion, persistence failure injection, and concurrent approval/execution.
The full aggregate also preserves phishing, credential, ransomware, malware,
security, dashboard, and response regressions.

The frontend checks are source/wiring checks and small component-state checks;
they do not render a browser or click through the application. The frontend
panel sends `POST /api/v1/threats/investigations` with `source`, `sender`,
`subject`, `content`, and a stable `event_id`, then reloads
`GET /api/v1/threats/investigations/{case_id}` for the persisted case.

## Persistence guarantees and remaining gaps

- Mongo is the customer-operation mode and is not silently replaced by local
  JSON. Live Mongo connectivity, index creation, duplicate-key races across
  processes, and restart durability were not verified in this environment.
- Local JSON is an explicitly selected development fallback only. Its file
  replacement is not a transactional database, backup, or crash-recovery
  guarantee.
- Embedded `audit_events` are persisted with each case. They are application
  audit records, not tamper-proof logs. A database write failure leaves the
  prior case unchanged in the focused failure-injection path.
- The slice records simulated response completion only. It never quarantines,
  blocks, deletes, terminates processes, or delivers external messages.
- Browser acceptance and the required Mongo acceptance remain unresolved.

## Required Mongo acceptance

Against a configured test Mongo and running FastAPI application, verify:

1. Login, then submit the same JSON with the same `event_id` twice and confirm
   one `case_id`; submit the same key with changed content and confirm `409`.
2. Submit ordinary and suspicious email payloads and reload each case after a
   service restart; confirm evidence, detector mode, audit actor, report ID,
   and response history remain present.
3. Run concurrent approval and execution requests from separate clients;
   confirm one state transition and one execution record.
4. Confirm unauthenticated requests return `401`, user approval/execution
   returns `403`, missing cases return `404`, and Mongo outage returns `503`
   without creating a local fallback file.

## Required browser acceptance

This has not been performed. Manually login, open Phishing, submit a benign
email, submit a suspicious email, inspect the visible mode/evidence, reload
the selected case, classify it, approve the clearly simulated response, and
confirm the execution history. Repeat a submission with the same event ID and
confirm the original case remains selected. Record browser evidence separately
from the automated results above.

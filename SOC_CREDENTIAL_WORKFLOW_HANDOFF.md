# Credential-stuffing workflow handoff

Date: 2026-11-04

## Scope and canonical path

The canonical path is the new authenticated batch route
`POST /api/v1/credential-stuffing/investigations/import` →
`PhishingInvestigationService.import_batch(event_kind="credential_login")`
→ the existing `CredentialStuffingService.process_login_event` detector →
the existing `PhishingInvestigationStore` case/audit persistence → shared
queue, analyst decision, approval, simulated execution, and PDF routes.
The older `/login-event` and `/analyze` routes remain compatibility paths;
they now reject undeclared fields rather than accepting secrets silently.

Relevant implementation files:

- `backend/api/routes/credential_stuffing.py`
- `backend/services/credential_stuffing_service.py`
- `backend/services/phishing_investigation_service.py`
- `backend/services/incident_report_generator.py`
- `frontend/src/components/CredentialStuffing/CredentialLoginInvestigation.jsx`
- `frontend/src/pages/CredentialStuffingModule.jsx`

## Contract and semantics

The import contract is `credential-login-1.0`: `schema_version`, `import_id`,
`source`, bounded `provenance`, and up to 100 records. Each record requires
`source_record_id`, `event_id`, ISO event-time, `account`, `source_ip`, and
`login_outcome` (`success` or `failure`). Request bytes use the existing
2 MiB streaming limit. Pydantic rejects unknown fields, including passwords,
tokens, and authentication secrets; attachments and credentials are not part
of the contract.

Event time drives the existing five-minute detector window; ingestion time is
stored separately. Source namespace, source record ID, source event ID,
import ID, and provenance are retained. Duplicate import IDs recover the
existing import. A changed import payload conflicts. Reusing an event identity
with changed login content is recorded as a per-record conflict. Credential
episodes are deduplicated by source namespace, source IP, and the existing
five-minute bucket; thresholds were not changed. Out-of-order records are
evaluated by event time within a batch, and Mongo-backed prior events support
cross-batch windows.

Credential cases use the shared case collection with `case_type=
credential_stuffing`; they do not use email-only fields or a parallel case,
approval, audit, or report store. Evidence records failed attempts, accounts,
source IP, window, detector version/mode, provenance, and the limitation that
failed-login patterns do not confirm account compromise. Classification,
approval, and `simulated_completed` response execution remain separate states.

## Verification evidence

Automated focused backend command (Python from the existing isolated
environment):

```powershell
$env:PYTHONPATH='backend'; $env:PYTHONDONTWRITEBYTECODE='1'
C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider `
  backend/tests/test_credential_stuffing_demo.py `
  backend/tests/test_credential_investigation_workflow.py `
  backend/tests/test_phishing_security_acceptance.py `
  backend/tests/test_phishing_investigation_slice.py `
  backend/tests/phishing_detection/test_phishing_product_workflow.py `
  backend/tests/phishing_detection/test_demo_api_acceptance.py
```

Result after the role-boundary test was updated to reflect the intended
permission: **45 passed, 9 warnings, 14.00s**. The first run exposed that
existing test's old expectation that a `user` could classify a case; the test
was corrected and the backend now returns 403 for that action.

Rendered/wiring frontend command:

```powershell
node tests/credential-stuffing-demo.test.cjs
node tests/credential-login-investigation-rendered.test.cjs
node tests/phishing-investigation-ui.test.cjs
npm.cmd run lint
npm.cmd run build
```

Result: credential demo wiring passed; rendered credential interaction **1
passed**; existing phishing interaction **3 passed**; ESLint passed with no
errors/warnings; Vite production build passed (2694 modules). Build warnings
were the stale Browserslist database and the existing large bundle warning.

Authenticated isolated Mongo command shape (credentials were read from the
existing local `.env` in memory and were not printed; the generated database
was a fresh `acds_acceptance_<guid>` and not `acds`):

```powershell
# Set ACDS_MONGO_ACCEPTANCE=1, ACDS_MONGO_TEST_URI with authSource=admin,
# and ACDS_MONGO_TEST_DB=acds_acceptance_<guid> in the process only.
C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider `
  backend/tests/integration/test_credential_workflow_mongo_acceptance.py
```

Result: **1 passed in 5.55s**. This verified authenticated Mongo indexes,
credential import, threshold-crossing episode persistence, duplicate import
recovery, evidence and provenance reload through a fresh service instance,
and matching PDF generation. The existing shared phishing/Mongo and backup
acceptance run also completed **13 passed, 1 warning, 152.32s** in a separate
fresh isolated database. Those suites cover the shared assignment/response,
backup, and recovery foundation; they are not credential-specific concurrency
proof.

The credential Mongo test uses the existing detector service with synthetic
data; its persisted detection mode is not relabeled as ML. The focused unit
workflow explicitly forces fallback rule mode, while the Mongo test leaves the
configured credential detector unchanged. Existing phishing regression tests
also exercised the saved phishing model, but no credential model claim is made
here.

## Limits and remaining gates

## Reliability closure evidence — 2026-11-04

The following command used a fresh authenticated `acds_acceptance_<guid>`
database, with each test fixture adding its own unique suffix. Credentials
were read from the existing local `.env` in memory and were not printed:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<authenticated URI with authSource=admin>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<guid>'
$env:PYTHONPATH='backend'
C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider `
  backend/tests/integration/test_credential_workflow_mongo_acceptance.py
```

Result: **4 passed in 36.57s**. Independent processes verified:

- identical imports produced 12 durable events and one credential episode/case;
- event-time windows used deterministic event timestamps, including an
  out-of-order cross-batch import and concurrent overlapping batches;
- changed event content under an existing identity returned a per-record
  conflict;
- assignment races yielded one success and one stale-update conflict;
- concurrent approvals/executions yielded one simulated execution;
- changing proposed actions after approval invalidated execution;
- credential event, alert, and response-recommendation writes respected the
  shared quiescence lock;
- backup scope included credential events, alerts, response recommendations,
  imports, cases, audits, reports, and PDFs;
- isolated restore preserved data and checksums, replaying the import was
  idempotent, and a prior approval remained evidence but did not authorize
  execution after restore.

The implementation fixes demonstrated by those tests were: honoring the
versioned `event_time` field instead of silently using ingestion time,
handling a concurrent unique event/alert insert as an idempotent winner,
adding credential collections to the backup manifest, gating credential
writes during quiescence, reconciling late-arriving overlapping event windows,
and not rejecting empty restored collections solely because Mongo had not
materialized an implicit `_id_` index.

The focused source/regression command still passed **45 tests, 9 warnings in
14.32s**. The broader shared Mongo command was rerun with only
`ACDS_MONGO_*` test variables so the configured application database remained
distinct; it produced **12 passed, 1 failed, 1 warning in 134.97s**. The one
failure is the existing email `test_mongo_stale_worker_cannot_overwrite_newer_recovery`:
its newer resume returns successfully while the old worker also completes,
where the test expects one `StateConflict`. This is outside the credential
workflow changes and remains an open shared-recovery blocker; no assertion was
weakened.

- Browser click-through, Docker, and live customer deployment were not
  performed. Frontend evidence above is rendered test evidence, not browser
  acceptance.
- Credential-specific independent-process race tests for assignment and
  response execution, and credential-specific backup/restore replay, remain
  unverified; the shared Mongo/backup suites are supporting evidence only.
- Delayed events outside the five-minute rule window are not retroactively
  classified; the existing detector thresholds and window are unchanged.
- Failed-login evidence indicates suspicious activity, not confirmed
  compromise. Response actions are recommendations/simulations only.
- The local fallback persistence mode remains explicitly selectable for
  development, while customer operation must use the durable Mongo mode.
- This does not establish production, enterprise, browser, Docker, or
  crash-recovery readiness.

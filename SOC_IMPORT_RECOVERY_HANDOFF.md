# SOC import recovery handoff

Date: 2026-11-03
Scope: interrupted recovery for the existing authenticated JSON email import path. No new store, detector, integration, framework, enforcement, or external delivery was added.

## Recovery path

`POST /api/v1/threats/investigations/import` validates and durably reserves the import, then uses the existing `PhishingInvestigationService.submit` detector/evidence pipeline and case/report persistence. Recovery is explicit through:

`POST /api/v1/threats/investigations/import/{import_id}/resume`

Resume marks failed/stale leases retryable, atomically claims eligible records, reuses deterministic event IDs and case idempotency, persists per-record outcomes, and finalizes the import only when all records are terminal.

Persisted per-record states are `pending`, `processing`, `retryable`, `completed`, `duplicate`, `conflict`, and `failed`. Public responses redact stored input bodies and show interrupted records as `interrupted`; failed/interrupted records are excluded from successful counts and never represented as safe.

## Defects found and fixed during conclusive verification

1. Resuming an already persisted `detection_failed` case was classified as `duplicate`. The service now gives `detection_failed` precedence, preserving `failed` outcome and `partial` import status.
2. The Mongo acceptance fixture mapped parent and child import persistence inconsistently. Parent and child processes now use separate, uniquely named case/import collections in the same isolated database, matching the production store design and preventing case indexes from interacting with import documents.
3. The stale-worker test used a fixed parent sleep and a Windows multiprocessing event that did not provide a reliable claim handshake. It now uses a bounded temporary marker written immediately after the atomic claim.
4. The recovery helper called nonexistent `store.find`; it now uses the existing `store.get` API.
5. Completed records are intentionally preserved as `completed` during resume. The boundary assertions now verify that completed work is not reprocessed; only a case-saved-before-result record becomes `duplicate`.
6. Heavy FastAPI app imports were deferred to the one API-specific test, reducing Windows spawn startup time without changing product code.

## Interruption method

The existing acceptance fixture uses independent Windows `multiprocessing` processes, each with its own authenticated Mongo client. Each interruption worker terminates with a distinct `SystemExit` after the target durable boundary:

- `interrupt_before`: import reservation saved, before processing.
- `interrupt_after_record`: one record result saved, before the next record.
- `interrupt_after_case`: investigation saved, before its import result.
- `interrupt_before_completion`: all record results saved, before import completion/status update.

The stale-worker test starts an independent slow worker, waits for its atomic claim marker, then starts a newer worker after the five-second lease is expired. The old worker’s result update must receive `StateConflict`; it cannot overwrite the newer result.

## Exact Mongo commands and results

All runs were local in `C:\ACDS`. Each command read existing local Mongo credentials in memory, constructed an authenticated URI with `authSource=admin`, generated a new `acds_acceptance_<guid>` database, and used the fixture safety check rejecting the configured application database. Credentials, URI userinfo, and database passwords were never printed. No records were deleted.

The command pattern was:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<masked authenticated localhost URI with authSource=admin>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<guid>'
$env:PYTHONPATH='backend'
python -m pytest -q --tb=no --timeout=30 backend/tests/integration/test_phishing_mongo_acceptance.py -k '<selector>'
```

Results, with a fresh isolated database for each invocation:

```text
-k import_recovers_each with ACDS_RECOVERY_BOUNDARY=before
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 16.12s; shell 19.67s
=> import saved before processing; fresh process resumed both records; cases/evidence retained

-k import_recovers_each with ACDS_RECOVERY_BOUNDARY=after-record
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 15.95s; shell 19.53s
=> one completed record remained completed and was not reprocessed; remaining record completed after resume

-k import_recovers_each with ACDS_RECOVERY_BOUNDARY=after-case
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 16.25s; shell 19.51s
=> persisted case was recovered as duplicate; no second durable case; evidence/report association retained

-k import_recovers_each with ACDS_RECOVERY_BOUNDARY=before-completion
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 17.34s; shell 20.75s
=> all record results remained completed; fresh process saved final import completion

-k stale_worker
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 22.85s
=> stale worker was rejected with StateConflict; newer result remained; one case persisted

-k import_retry_conflict_and_concurrent_resume
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 19.13s; shell 23.89s
=> concurrent retries produced one durable case/result; same-content retry was idempotent; changed content raised EventConflict

-k email_import_persists
=> exit 0; 1 passed, 8 deselected, 1 warning; pytest 4.37s; shell 8.15s
=> persisted import, case, evidence, report association, fresh store reload, and idempotent retry
```

The earlier bounded failures were therefore tool-window/fixture issues, not unresolved application hangs. `pytest-timeout` diagnostics identified the fixed parent sleep and later the collection/helper defects; no Mongo operation remained blocked after those fixes.

## Other verification

```text
python -m py_compile backend/services/phishing_investigation_service.py backend/tests/integration/test_phishing_mongo_acceptance.py backend/tests/test_phishing_investigation_slice.py
=> passed

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py
=> 36 passed, 6 warnings in 9.11s
```

Existing rendered recovery coverage remains:

```text
cd frontend; node --test tests/*.test.cjs
=> 16 passed, 0 failed
```

## Recovery guarantees and limits

- Completed records retain case, evidence, report, event, and import associations after fresh-process reload.
- Same import/content retry returns the existing import and does not re-run completed records.
- Changed content under the same import identity returns conflict.
- Active leases are protected; stale leases are explicitly recoverable.
- A stale worker cannot overwrite a newer worker’s durable result because result updates require the current lease ID.
- Response approval and simulated execution remain behind existing classification/approval gates; recovery does not bypass response controls.
- This proves duplicate durable-result prevention, not exactly-once detector computation across crashes. If a process dies after detector computation but before case persistence, a later retry may compute again. If the case was persisted first, event idempotency prevents a second durable case.
- No automatic background reconciler was added. Uncertain active work remains `processing`/`interrupted` until its lease is stale and an operator explicitly resumes it.
- Audit records are persisted but are not claimed tamper-proof.

## Not verified

These tests verify application-process interruption and fresh application/service processes only. They do not verify Mongo restart recovery, host failure, network partitions, backup restoration, Docker runtime, browser acceptance, or production readiness. Browser acceptance remains blocked as recorded in `SOC_BROWSER_ACCEPTANCE.md`; browser automation was not retried.
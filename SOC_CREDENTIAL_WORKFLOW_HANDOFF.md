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

The earlier shared Mongo result was **12 passed, 1 failed, 1 warning in
134.97s**; the stale-worker failure and its cause are superseded by the
closure evidence below. The focused source/regression command passed **45
tests, 9 warnings in 14.32s**. No stale-worker assertion was weakened.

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

## Shared stale-worker closure — 2026-11-04

The previously failing shared test was
`backend/tests/integration/test_phishing_mongo_acceptance.py::test_mongo_stale_worker_cannot_overwrite_newer_recovery`.
The original assertion required exactly one successful worker and exactly one
`StateConflict`. The original shared run ended with 12 passed and 1 failed in
134.97s; its sanitized result list showed both staggered `resume` workers
returning `ok=True`.

Root cause was timing in the acceptance harness: the second process could
start while the first lease was still active, observe no claimable work, and
still update the import document successfully. If it started after the
five-second lease expiry, the same test passed. This was not evidence that
credential reconciliation changed the production lease predicate.

The helper now coordinates on durable Mongo state. It starts the first worker
after its claim marker, starts recovery immediately, waits for the persisted
lease to expire, requires a durable second claim marker, and uses bounded
child-process joins. Worker diagnostics contain only operation, PID, and typed
error names/messages. The production update remains lease-owner guarded, so
the old worker cannot overwrite the newer owner's result.

Evidence:

The final credential command shape was:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'; $env:ACDS_MONGO_TEST_URI='<authenticated local URI>'; $env:ACDS_MONGO_TEST_DB='acds_acceptance_<guid>'; $env:MONGO_URI=$env:ACDS_MONGO_TEST_URI; $env:DB_NAME=$env:ACDS_MONGO_TEST_DB; $env:PYTHONPATH='backend'; $env:PYTHONDONTWRITEBYTECODE='1'; C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend/tests/integration/test_credential_workflow_mongo_acceptance.py
```

The URI placeholder represents credentials read from local configuration in
memory; it was not printed. The final shared-suite command used the same
authenticated isolated variables but only `ACDS_MONGO_TEST_URI` and
`ACDS_MONGO_TEST_DB`, leaving the application database configuration distinct:

```powershell
C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend/tests/integration/test_phishing_mongo_acceptance.py backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py
```

- Individual stale-worker test on a fresh authenticated isolated database: **1
  passed in 23.05s**.
- Three additional fresh-database repetitions: **3/3 passed** (25.55s,
  24.36s, 24.40s); total assessment **4/4**.
- Original shared order, email Mongo acceptance plus backup/restore: **13
  passed, 1 warning in 136.86s**.
- Fresh authenticated isolated credential Mongo acceptance: **4 passed in
  35.34s**.
- Focused backend regressions: **45 passed, 9 warnings in 14.32s**.

Credential backup/quiescence and post-restore approval safety were verified
separately. No claim is made that stale-worker recovery and backup locking were
exercised in one transaction. Browser and Docker acceptance remain
unverified.

## Synthetic credential challenge set — 2026-11-06

Added `test_cases/credential_synthetic_challenge.json`, a versioned (`1.0`)
synthetic-only set using `.test` accounts, TEST-NET IPs, and no passwords,
tokens, customer data, or enforcement. It covers ordinary retries,
legitimate shared-IP successes, repeated failures across six accounts, and a
reverse-arrival replay of the same repeated-failure events.

Exact command:

```powershell
$env:PYTHONPATH='.'; python test_cases/evaluate_credential_synthetic_challenge.py
```

Result: **completed successfully in 7.1s**. The evaluator uses a fresh
in-memory collection set for each scenario, but calls the production
`CredentialStuffingService.process_login_event` and `_detect` methods. It is
isolated detector evidence, not authenticated Mongo acceptance.

| Scenario | Expected | Observed | Triggered rules | False alert / miss |
|---|---|---|---|---|
| Ordinary retries | No alert | No alert; score 0.00 | None | No / No |
| Legitimate shared-IP activity | No alert | No alert; score 0.25 | `unique_usernames_from_ip` (sub-threshold) | No / No |
| Repeated failures across multiple accounts | Alert | Alert; score 0.70; 3 alert records as the stream crossed the threshold | `failed_attempts_from_ip`, `unique_usernames_from_ip`, `user_agent_variation` | No / No |

The detector reported `fallback_rule_based` for all scenarios because the
local model artifact was unavailable; no ML claim is made. The configured
five-minute window and 0.40 alert threshold were unchanged. The repeated
failure fixture intentionally has two failures per individual account, so
`failed_attempts_for_username` did not trigger; the set instead exercised the
IP-volume, account-cardinality, and user-agent-variation rules.

The reverse-arrival replay used the exact same 12 event records in reverse
arrival order. Chronological arrival produced an alert (score 0.70); reverse
arrival produced no alert (score 0.00). This demonstrates arrival-order
sensitivity in the current streaming path because each event is evaluated
against events already stored with timestamps no later than that event. It is
recorded as a detector limitation; rules, thresholds, and production code were
not changed. A batch/reconciliation path would need separate verification
before claiming order-independent detection.

The generated result artifact is
`test_cases/credential_synthetic_challenge_result.json`; it contains only
synthetic detector output and no secrets. No browser, Docker, Mongo, restart,
or customer-effectiveness claim follows from this challenge run.

## Supported import-path order replay — 2026-11-06

The synthetic evaluator and the authenticated import path use the same
production detector: `CredentialStuffingService.process_login_event`, which
calls `_detect` with the unchanged five-minute event-time window and 0.40
alert threshold. The direct evaluator calls that method one event at a time
without `additional_events`; it therefore measures the raw streaming path.

The supported path is different at the service boundary:
`POST /api/v1/credential-stuffing/investigations/import` →
`PhishingInvestigationService.import_batch` → `_process_import` →
`submit_credential` → `CredentialStuffingService.process_login_event`.
`_process_import` passes the current batch as `additional_events`, reads
durable event-time records, and performs the documented credential
reconciliation pass before finalizing the import.

Exact sanitized command shape (credentials were read from local `.env` in
memory and were not printed):

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<authenticated local URI with authSource=admin>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<unique-prefix>'
$env:PYTHONPATH='.'
python test_cases/evaluate_credential_import_order.py
```

The script generated three fresh `acds_acceptance_*` databases, refused the
application database, and used the authenticated Mongo connection. It did not
drop collections or modify existing data. The final output was:

| Import shape | Durable events | Alert records | Cases | Matched alert event IDs | Case-associated source records |
|---|---:|---:|---:|---|---|
| Chronological single batch | 12 | 3 | 1 | Same three threshold-crossing IDs | records 9, 10, 11 |
| Reverse-arrival single batch | 12 | 3 | 1 | Same three IDs | records 9, 10, 11 |
| Two batches (first 6, then reverse last 6) | 12 | 3 | 1 | Same three IDs | records 9, 10, 11 |

Final durable alert counts, event IDs, case counts, episode IDs, and the set
of case-associated records agreed across all three databases. The case IDs
were intentionally different because each database was fresh. Before the
later reconciliation fix, the representative event differed between arrival
orders; that prior result is retained as the defect evidence. The corrected
replay is recorded below.

The supported import contract accepts only `source_record_id`, `event_id`,
`event_time`, `account`, `source_ip`, and `login_outcome`; the evaluator's
extra user-agent fields are intentionally not part of this import contract.
Accordingly, supported case evidence showed the IP-volume and unique-account
rules, with `fallback_rule_based` mode because the local model artifact was
unavailable. No ML or customer-effectiveness claim is made.

The rerun completed successfully in 14.7s. The raw JSON evidence is in
`test_cases/credential_import_order_result.json`. No source detector or
threshold code was changed. Browser, Docker, and production acceptance
remain unverified.

## Arrival-order-stable episode evidence — 2026-11-06

Root cause: a credential case was initially saved using whichever event first
crossed the threshold. Reverse arrival could create the case from the latest
event, while chronological arrival created it earlier; later events did not
always trigger a second refresh. Alert documents and the deterministic episode
ID were correct, but the case snapshot's representative event and observed
facts differed.

The fix defines the case summary as the **reconciled episode as a whole**.
For the persisted five-minute episode, the representative event is selected
by greatest event time, then greatest normalized event ID as a stable tie-break.
Evidence now records the summary basis, representative event, event count,
event IDs, window start/end, and complete observed facts. Reconciliation uses
the already validated import batch when future events have not yet been
persisted, then uses durable events on later updates.

The persistence update is restricted to event, detection, evidence, audit, and
updated timestamp fields. It cannot update `response`, proposal hashes,
approval, or execution state. A `credential_episode_reconciled` audit entry is
added when the snapshot changes; prior audit entries are retained.

Focused regression:

```powershell
$env:PYTHONPATH='backend'; python -m pytest -q backend/tests/test_credential_investigation_workflow.py
```

Result: **5 passed, 2 warnings in 10.53s**. The regression confirms
chronological and reverse replays have identical representative event,
evidence, and detection snapshots, and that a late evidence refresh preserves
an already approved response proposal exactly.

Authenticated Mongo replay used three new isolated `acds_acceptance_*`
databases:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<authenticated local URI with authSource=admin>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<unique-prefix>'
$env:PYTHONPATH='.'
python test_cases/evaluate_credential_import_order.py
```

Result: **completed in 13.0s**. Chronological single-batch, reverse
single-batch, and two-batch (first six, then reverse last six) runs each
persisted 12 events, 3 alert records, and 1 case. Matched alert IDs,
representative case event, episode ID, and final case evidence all agreed.
The comparison reported `final_case_evidence_equal=true`,
`final_alert_counts_equal=true`, `final_case_counts_equal=true`, and
`representative_case_event_equal=true`. Each case represented all 12 events
with the same observed facts and `fallback_rule_based` mode.

The isolated Mongo replay did not alter application data. Browser, Docker,
crash-recovery, and production effectiveness remain unverified.


## Pilot freeze replay corrections - 2026-11-08

Base revision `9f84ea76fb59b7f8e5851a0839766fd61c7f698a` plus scoped changes.
The previous replay exited 0 despite failed records. That result is superseded:
all comparison and success conditions now assert, including nonzero expected
event/alert/case counts. The harness patches the detector's runtime import
namespace as well as its backend-qualified alias, avoiding the default DB path.

Demonstrated defects fixed:

- Mongo returns naive UTC timestamps; comparing them directly with incoming
  aware UTC timestamps produced false payload conflicts. Normalize reloaded
  events before idempotency comparisons, including the concurrent insert branch.
- `_detect` now normalizes its representative event before comparing it with
  additional events, preventing the reverse/split-batch reconciliation TypeError.
- Preserve `source_event_id` through detector normalization. Reconciled cases
  retain the submitted ID instead of substituting an internal hashed ID.
- Define comparison fields before the concurrent-insert branch can use them.
- Final replay regression exposed a second UTC bug: `json_safe` treated naive
  Mongo UTC as Windows local time (12:01:50 became 07:01:50 UTC). Explicitly attach
  UTC before serialization. The initial strengthened Mongo run failed 1/4 tests
  with `event_id is already associated with different login content`; after the
  fix, all five credential/malware Mongo tests pass. An offset-aware unit test
  also confirms explicit offsets are converted, not stripped. Existing stored
  timestamps are not migrated; any previously shifted snapshots need review.
- Bound integration fixture names below Mongo's 63-character limit; the earlier
  OperationFailure skips came from overlong test names. Adding ping alone did
  not fix those skips, and should not be described as an authentication fix.

The existing uncommitted episode reconciliation uses latest event-time plus
stable event-ID ordering and preserves response fields. The freeze includes
that reviewed implementation and its existing focused regression, rather than
claiming it was already in the parent commit. Detector weights/thresholds and
episode IDs are unchanged; existing cases are not migrated or rewritten here.

```powershell
python test_cases/run_pilot_closeout.py --seconds 90 test_cases/evaluate_credential_import_order.py
```

Final rerun exit **0**, **6.23s**, three fresh authenticated isolated databases. Each
ordering persisted 12 events, 3 alerts, one case. All seven final comparison
assertions passed: counts, event IDs, episode, associated record IDs,
representative event and case evidence. Each database then classified/approved
its case, imported a thirteenth late event, and asserted exact response equality,
13-event evidence and preservation of preexisting audit IDs. No response was
executed in this replay. The stored synthetic data and earlier failure logs
were retained; no application records were targeted.

Focused Mongo regression also verifies a fresh detector retries the persisted
aware/naive UTC event idempotently (still 12 events) while a changed account
conflicts. Shared integration tests cover independent-process assignment and
execution races, proposal binding, backup quiescence/restore/replay and restored
approval safety. These are simulated actions only. See FINAL_DEMO_ACCEPTANCE.md
for final aggregate commands, counts and environment limitations.

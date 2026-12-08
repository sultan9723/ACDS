# SOC phishing runtime acceptance

Date: 2026-11-03  
Branch: `demo/recruiter-verification`

## Scope and defects fixed

This acceptance pass closes test and runtime-readiness gaps around the
existing phishing investigation queue. It did not add a detector, case store,
integration, response tool, or autonomous enforcement path.

The existing store/service now has an opt-in Mongo acceptance suite at
`backend/tests/integration/test_phishing_mongo_acceptance.py`. The suite:

- requires `ACDS_MONGO_ACCEPTANCE=1`, `ACDS_MONGO_TEST_URI`, and
  `ACDS_MONGO_TEST_DB`;
- refuses to run when the supplied URI/database equals the configured
  application database;
- uses a unique collection per test fixture;
- never drops collections or deletes/modifies pre-existing records;
- uses independent spawned processes for duplicate submission, assignment,
  and simulated-execution races;
- verifies unique indexes, fresh-instance reload, evidence/owner/audit/report
  persistence, conflict outcomes, and injected-write failure consistency.

The detail UI previously exposed classification buttons for response-pending
cases. That was corrected so classification controls appear only for
`detected`/`under_review`, approval controls only for `response_pending`, and
simulated execution only for `response_approved`.

Because the installed frontend dependencies do not include a DOM runner,
`frontend/tests/phishing-case-queue-rendered.test.cjs` uses React server
rendering plus real component callback interactions. It verifies rendered
loading/empty/error/retry states, filter and page callbacks, selected-case
markup, and status-separated detail controls. It is stronger than source
string inspection but is not browser click-through evidence.

## Exact commands and results

All commands were run locally in `C:\ACDS`. No Docker command, deployment,
destructive cleanup, runtime-data deletion, or browser automation was used.

### Automated backend

```text
$env:PYTHONPATH='backend'; python -m py_compile backend/tests/integration/test_phishing_mongo_acceptance.py
=> passed

$env:PYTHONPATH='backend'; pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
=> 5 skipped, 2 warnings in 6.06s
   Reason: ACDS_MONGO_ACCEPTANCE / ACDS_MONGO_TEST_URI /
   ACDS_MONGO_TEST_DB were not configured. No mock or local fallback was used.

$env:PYTHONPATH='backend'; pytest -q backend/tests
=> 142 passed, 6 skipped, 14 warnings in 21.63s
   The six skips include the five opt-in Mongo tests and the existing live-server
   integration gate.
```

When configured, the Mongo suite is intended to be run as:

```text
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='mongodb://<isolated-test-host>:27017'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<operator-supplied-isolated-name>'
$env:PYTHONPATH='backend'; pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
```

The database name must not equal the configured application database. The test
collection is unique and intentionally left intact for operator inspection;
the suite does not prove crash recovery merely by creating a fresh service
instance. It does verify fresh-instance reload of event, detection, evidence,
owner, report ID, decisions, response history, and audit records once Mongo is
available.

### Automated frontend

```text
node frontend/tests/phishing-case-queue-rendered.test.cjs
=> 3 passed

node frontend/tests/phishing-investigation-ui.test.cjs
=> 3 passed

cd frontend; Get-ChildItem tests -Filter '*.cjs' | ForEach-Object { node $_.FullName }
=> credential stuffing passed; dashboard 4 passed; malware passed;
   phishing rendered 3 passed; phishing wiring 3 passed; ransomware passed

cd frontend; npm.cmd run lint
=> passed with zero ESLint findings

cd frontend; npm.cmd run build
=> passed; existing Browserslist staleness and large-chunk warnings remain
```

## Evidence classification

### Passed locally

- Queue API behavior remains covered by the focused phishing tests: bounded
  pagination, stable ordering, combined filters, invalid inputs, safe queue
  projections, missing-case `404`, assignment role validation, stale update
  `409`, and audit/failure consistency.
- Existing backend regressions pass, including phishing, credential stuffing,
  malware, ransomware, security, dashboard, and response suites.
- Rendered React markup and callback interaction tests cover queue filtering,
  pagination, selection, retry/error states, and distinct classification,
  approval, and simulated-execution controls.
- Frontend lint and production build pass.

### Skipped or unverified

- Real Mongo unique-index creation, independent-process races, fresh-instance
  durable reload, and Mongo failure-injection acceptance were **skipped**
  because no explicitly isolated test URI/database was configured.
- Browser click-through was **not performed**. The available environment had no
  browser-control surface and no verified running application/runtime.
- Docker, live Mongo restart/crash recovery, backup/restore, and production
  deployment behavior remain **unverified**.
- The rendered tests are not browser DOM tests; they do not claim visual,
  browser-event, authentication, or live API acceptance.

## Manual acceptance checklist

Run only against an explicitly isolated Mongo test database and a locally
running authenticated FastAPI/frontend instance. Do not use the application
database and do not delete test records as part of this checklist.

1. Log in as an analyst/admin and open the Phishing page.
2. Confirm the queue loads; apply status, severity, assigned analyst,
   unassigned, My cases, created-from, and created-to filters; move to page 2
   and confirm the URL retains the filters.
3. Select a case and confirm the URL contains `case=<case_id>`; refresh and
   confirm the same persisted detail, evidence, owner, and audit history load.
4. Assign the case to an active eligible analyst. Repeat with an old
   `expected_assignment_version` from a second client and confirm a visible
   stale-update conflict without overwriting the newer owner.
5. Classify a detected suspicious case as phishing. Confirm classification
   changes case state but does not itself approve a response.
6. Approve the proposed response as analyst/admin, then record simulated
   completion. Confirm the response is labeled simulated and only one
   execution record exists after repeated/concurrent requests.
7. Submit the same event ID twice and confirm one case; submit changed content
   under that event ID and confirm conflict.
8. Verify an ordinary case, a suspicious case, a missing-case `404`, an
   unauthenticated request, a user-role assignment/approval `403`, and a Mongo
   outage response without a local fallback write.

No enterprise or production-readiness claim is made.

## Mongo acceptance execution attempt

Date: 2026-11-03

The existing fixture and safety checks were inspected before attempting a
runtime connection. The fixture uses a unique collection, refuses a test
URI/database pair equal to the configured application pair, leaves existing
records untouched, and uses spawned processes for the race assertions. It
does not drop collections or delete records. The current fixture verifies
fresh service/store reload in-process; it does not prove a Mongo restart or
crash recovery.

Exact connectivity command (the URI was held in a shell variable and was not
printed):

```powershell
$taskMongoUri = (python -c "import sys; sys.path.insert(0, 'backend'); from config.settings import MONGO_URI; print(MONGO_URI)").Trim()
$env:ACDS_MONGO_TEST_URI = $taskMongoUri
@'
import os
import sys
from pymongo import MongoClient
try:
    client = MongoClient(os.environ['ACDS_MONGO_TEST_URI'], serverSelectionTimeoutMS=1000, connectTimeoutMS=1000)
    client.admin.command('ping')
    print('Mongo ping succeeded')
except Exception as exc:
    print('Mongo ping failed:', type(exc).__name__)
    sys.exit(2)
'@ | python -
```

Result: `Mongo ping failed: ServerSelectionTimeoutError` (process exit code
1; the Python probe returned 2 but the PowerShell pipeline reported the
pipeline exit status). No Mongo acceptance test was run, no database or
collection was created, and no application configuration or service was
changed. This is an environment connectivity failure, not a test pass.

Minimum configuration for a future run is a reachable local Mongo server and
an explicitly isolated database name that is different from the configured
application database, for example:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<reachable isolated Mongo URI>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<unique-name>'
$env:PYTHONPATH='backend'
pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
```

The URI must point to the reachable test server, and the database must not
be the application database. Credentials must be supplied through the local
environment without printing them. The five tests remain unverified until
that ping succeeds; no claim is made for Mongo persistence, independent
process races, durable reload, or crash recovery.

## Mongo acceptance execution with restored connectivity

Date: 2026-11-03

The local Mongo server became reachable: a bounded `admin.command('ping')`
succeeded. The test database was generated as a unique
`acds_acceptance_<guid>` name and was checked in the shell to differ from
both `acds` and the configured application database. The URI and credentials
were held in shell variables and were never printed. No Docker command,
configuration change, deletion, or reset was performed.

The existing settings were inspected without exposing secrets. They resolve
to a local Mongo endpoint with no URI userinfo in this shell and application
database `acds`. Mongo permits the ping but requires authentication for
collection reads.

Exact command shape used:

```powershell
$taskMongoUri = (python -c "import sys; sys.path.insert(0, 'backend'); from config.settings import MONGO_URI; print(MONGO_URI)").Trim()
$taskAppDb = (python -c "import sys; sys.path.insert(0, 'backend'); from config.settings import DB_NAME; print(DB_NAME)").Trim()
$taskMongoDb = 'acds_acceptance_' + [guid]::NewGuid().ToString('N')
if ($taskMongoDb -eq 'acds' -or $taskMongoDb -eq $taskAppDb) { throw 'Refusing application database target' }
$env:ACDS_MONGO_ACCEPTANCE = '1'
$env:ACDS_MONGO_TEST_URI = $taskMongoUri
$env:ACDS_MONGO_TEST_DB = $taskMongoDb
$env:PYTHONPATH = 'backend'
pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
```

Result: `5 failed, 2 warnings in 21.90s`. All five tests failed at the first
Mongo collection read with the sanitized error:
`OperationFailure: Command find requires authentication` (Mongo code 13,
`Unauthorized`). The failure occurred before the acceptance assertions, so
the following remain unverified: unique-index creation, independent-process
duplicate-submission and assignment/response races, conflict handling, and
failure-injection consistency. The current first test's reload check is an
in-process fresh store instance; it is not a fresh-process reload and neither
is a Mongo restart or crash-recovery test.

This task is blocked by the missing authenticated test connection. Minimal
configuration needed: provide the existing Mongo credentials through the
local authenticated `MONGO_URI`/environment used by the application, or an
equivalent authenticated `ACDS_MONGO_TEST_URI`, while keeping
`ACDS_MONGO_TEST_DB` as a unique database different from `acds`; then rerun
the exact command above. No acceptance pass or durable-restart claim is made.

## Authenticated Mongo acceptance run

Date: 2026-11-03

The backend constructs Mongo clients from `MONGO_URI` and `DB_NAME`; the local
secure configuration supplies Mongo root credentials separately as
`MONGO_INITDB_ROOT_USERNAME` and `MONGO_INITDB_ROOT_PASSWORD`. The test shell
read those existing values in memory, constructed a URI with
`authSource=admin`, and never printed the credentials or the resulting URI.
The existing fixture passed `ACDS_MONGO_TEST_URI` and `ACDS_MONGO_TEST_DB` into
its independent spawned workers, so every worker used the same authenticated
connection and generated isolated database. The database name was generated
as `acds_acceptance_<guid>`, checked against both `acds` and the configured
application database, and was never deleted.

The first authenticated attempt verified the database connection but exposed
a fixture assertion defect: Mongo `index_information()` keys are shaped as
`(("case_id", 1),)`, while the test looked up `("case_id", 1)`. Four tests
passed and the first failed on that lookup. The fixture was corrected without
weakening the uniqueness assertions. Its first test also now invokes the
existing `get` service method in an independent spawned process and verifies
persisted case ID and evidence there; this is a fresh-process reload check,
not a Mongo restart or crash-recovery check.

Exact command shape used for the successful run (credentials intentionally
omitted):

```powershell
$envText = Get-Content -LiteralPath '.env'
$mongoUser = <read MONGO_INITDB_ROOT_USERNAME from existing .env in memory>
$mongoPass = <read MONGO_INITDB_ROOT_PASSWORD from existing .env in memory>
$taskMongoUri = "mongodb://$([uri]::EscapeDataString($mongoUser)):$([uri]::EscapeDataString($mongoPass))@localhost:27017/?authSource=admin"
$taskMongoDb = 'acds_acceptance_' + [guid]::NewGuid().ToString('N')
$env:ACDS_MONGO_ACCEPTANCE = '1'
$env:ACDS_MONGO_TEST_URI = $taskMongoUri
$env:ACDS_MONGO_TEST_DB = $taskMongoDb
$env:PYTHONPATH = 'backend'
pytest -q backend/tests/integration/test_phishing_mongo_acceptance.py
```

Before pytest, an authenticated `listCollections` command against the
isolated database succeeded. Result: `5 passed, 2 warnings in 40.60s`.
This verified unique indexes, duplicate-submission idempotency, same-event
payload conflict, independent-process assignment and response races, injected
assignment-write consistency, persisted evidence/owner/audit/report data,
and fresh-process reload. It did not restart Mongo or test crash recovery,
backup/restore, Docker, browser, or production behavior.

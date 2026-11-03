# SOC backup/restore handoff

## Scope and implementation

The scoped utility is `backend/services/phishing_backup_restore.py`.
It exports the existing phishing workflow collections and associated report
files; it does not create a second persistence or detection implementation.

Backed-up Mongo collections are:

- `phishing_investigations` (case, normalized event, detection/evidence,
  ownership, decisions, response approval/execution history, and embedded
  audit events)
- `phishing_investigation_imports` (import status and per-record results)
- `phishing_investigation_audit` (separate audit records, when present)
- `phishing_investigation_agent_runs` (bounded read-only assistant traces,
  when present)
- `incident_reports` (report associations and metadata)

Associated PDFs and the selected entries from `reports_metadata.json` are
copied into the backup. On restore, report paths are rewritten to the new
report directory and the Mongo report documents are updated to those paths.
Mongo-generated internal `_id` fields are intentionally excluded from the
export; nested BSON values such as evidence `ObjectId` values are retained
using BSON-aware JSON serialization.

The manifest records application/schema/detector/assistant versions, source
database name, collection counts/index specifications, report checksums and
artifact checksums. It contains no credentials or tokens. The manifest does
not bundle application code, users, JWT secrets, Mongo users/roles, model
artifacts, or deployment configuration; those are restoration dependencies
that must be provisioned separately from protected configuration.

## Safety and consistency

Restore requires a new, explicitly named target database and a new report
directory. It refuses `acds`, the configured application database, non-empty
target databases, existing report directories, invalid manifests, path
traversal, missing artifacts, and checksum mismatches. Existing data is not
deleted or overwritten by this utility.

The low-level service API defaults to a **non-atomic logical snapshot**.
The supported CLI procedure below supplies the quiescence proof and records a
different manifest type, but it still does not provide Mongo/filesystem
atomicity. Without that CLI gate, collections and files are read
independently; the implementation does not request a Mongo transaction,
snapshot read concern, filesystem snapshot, or global write lock. The
manifest therefore records `live_writes_quiesced: false`. For a point-in-time
backup, operators must quiesce writes and coordinate the database/report
file reads. This is not a claim of crash-consistent live backup.

Restoration writes the validated exports into an empty isolated database and
separate report directory, recreates recorded indexes, rewrites report
paths, then verifies collection counts/index names and PDF SHA-256 checksums.
The acceptance test additionally verifies persisted case evidence, owner,
decision history, response history, import result, separate audit event,
assistant trace, report association, and a nested real BSON `ObjectId`.

Backups contain sensitive case material, including email metadata/content,
evidence, analyst decisions, ownership and audit history. Protect backup
directories with appropriate filesystem/database access controls and an
approved encrypted storage/transport mechanism. This change does not invent
or provide encryption, and no plaintext credentials or tokens are placed in
the backup.

## Verification evidence

### Operational CLI and supported procedure

The operational entry point is `backend/scripts/phishing_backup.py` and
supports three commands:

```powershell
python backend/scripts/phishing_backup.py backup --output <new-backup-dir> --reports-dir <source-reports-dir> [--database <configured-db>] [--quiesce-timeout 30]
python backend/scripts/phishing_backup.py validate --backup-dir <backup-dir>
python backend/scripts/phishing_backup.py restore --backup-dir <backup-dir> --database acds_restore_<unique-name> --reports-dir <new-restore-reports-dir>
```

The CLI obtains the configured Mongo URI/database from protected environment
settings. Credentials are not accepted as arguments, printed, or written to
the manifest. Restore database names must use the explicit
`acds_restore_<name>` form. The service additionally rejects `acds`, the
configured application database, non-empty databases and existing report
directories.

For this release, the supported consistency procedure is the CLI's
quiesced backup command. It atomically claims the single
`phishing_backup_control` lock document, waits up to the bounded
`--quiesce-timeout` for active import records and active assistant runs to
drain, and then blocks new phishing case/import/assistant writes and report
generation through the shared gate. The export runs while the lock is held;
the CLI releases it in a `finally` block. A process crash can leave a lock
requiring explicit operator inspection/recovery; it is not silently
reclaimed. Do not run this procedure against the user's currently running
instance without first arranging the supported application process and
report-writer boundary. The test below uses only isolated processes and
databases.

The resulting manifest is `quiesced_logical_snapshot`, not an atomic Mongo
or filesystem snapshot. The guarantee is limited to the gated workflow
writers being drained and blocked while records and report files are read;
Mongo snapshot isolation and crash consistency are not claimed. If the
source report or any artifact is missing/corrupt, backup fails visibly and a
valid manifest is not produced.

The following command was run from `C:\ACDS`. The wrapper read the existing
local `.env` credentials in memory, never printed them or the URI, created a
unique `acds_acceptance_backup_<guid>` database, authenticated with
`authSource=admin`, and restored into another unique database generated by
the test. It did not target `acds`, change application configuration, restart
Mongo/the application, or delete databases.

```powershell
$ErrorActionPreference='Stop'; $names=@('ACDS_MONGO_ACCEPTANCE','ACDS_MONGO_TEST_URI','ACDS_MONGO_TEST_DB','PYTHONPATH'); $old=@{}; foreach($n in $names){$old[$n]=[Environment]::GetEnvironmentVariable($n)}; try { $envMap=@{}; foreach($line in Get-Content .env){if($line -match '^\s*([^#=]+?)\s*=\s*(.*)\s*$'){$envMap[$matches[1].Trim()]=$matches[2].Trim().Trim('"').Trim("'")}}; if(-not $envMap.ContainsKey('MONGO_INITDB_ROOT_USERNAME') -or -not $envMap.ContainsKey('MONGO_INITDB_ROOT_PASSWORD')){throw 'Missing local Mongo credential settings in .env'}; $user=[uri]::EscapeDataString($envMap['MONGO_INITDB_ROOT_USERNAME']); $pass=[uri]::EscapeDataString($envMap['MONGO_INITDB_ROOT_PASSWORD']); $db='acds_acceptance_backup_'+([guid]::NewGuid().ToString('N')); $env:ACDS_MONGO_ACCEPTANCE='1'; $env:ACDS_MONGO_TEST_URI="mongodb://${user}:${pass}@127.0.0.1:27017/?authSource=admin"; $env:ACDS_MONGO_TEST_DB=$db; $env:PYTHONPATH='backend'; python -c "from pymongo import MongoClient; import os; c=MongoClient(os.environ['ACDS_MONGO_TEST_URI'],serverSelectionTimeoutMS=1500,connectTimeoutMS=1500); c[os.environ['ACDS_MONGO_TEST_DB']].command('listCollections'); c.close(); print('authenticated_isolated_mongo=ok')"; if($LASTEXITCODE -ne 0){throw "Mongo preflight failed with exit code $LASTEXITCODE"}; $sw=[Diagnostics.Stopwatch]::StartNew(); python -m pytest -q backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py; $code=$LASTEXITCODE; $sw.Stop(); Write-Output ("backup_restore_test_exit={0} duration_seconds={1:N2} isolated_database=true" -f $code,$sw.Elapsed.TotalSeconds); exit $code } finally {foreach($n in $names){[Environment]::SetEnvironmentVariable($n,$old[$n])}}
```

Result: `authenticated_isolated_mongo=ok`; **1 passed, 1 warning in 4.16s**;
wrapper duration **6.86s**, exit code **0**. The warning was an existing
Pydantic protected-namespace warning.

After the CLI/quiescence changes, the same sanitized wrapper ran:

```powershell
python -m py_compile backend/services/phishing_backup_restore.py backend/services/phishing_investigation_service.py backend/services/phishing_agent_store.py backend/services/incident_report_generator.py backend/scripts/phishing_backup.py backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py
python -m pytest -q backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py
```

The first command passed. The authenticated isolated preflight passed, then
the final acceptance suite passed **3 tests, 1 warning in 19.07s**; the
complete wrapper duration was **21.83s**, exit code **0**. The three tests covered the
original data/checksum/safety path, subprocess CLI backup → validation →
isolated restore, and the quiescence gate blocking new workflow work. The
subprocess test used synthetic source data and a unique source/restore
database; it did not target `acds` or delete databases.

The restored safety assertions also verified that an active synthetic
assistant run becomes `abandoned_after_restore` and inactive, while a prior
`response_approved` case is restored as `response_pending` with
`restored_requires_reapproval=true`. Historical approval data remains
available as `previous_approval`; no old worker or response execution is
resumed by restoration.

After the report-generation gate and test-isolation fix, focused regressions
were rerun with:

```powershell
$env:PYTHONPATH='backend'; python -m pytest -q backend/tests/test_phishing_investigation_agent.py backend/tests/test_phishing_investigation_agent_limits.py backend/tests/test_phishing_investigation_agent_api.py backend/tests/test_phishing_investigation_slice.py backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py backend/tests/test_credential_stuffing_demo.py
```

Result: **53 passed, 6 warnings in 9.26s**. Warnings were existing Pydantic,
multipart, and scikit-learn model-version warnings.

The CLI backup emitted `consistency=quiesced_logical_snapshot`, validation
emitted `valid_backup=true`, and isolated restore emitted
`restore_complete=true ... verified=true`. Captured CLI output was checked
not to contain the word `password`; credentials and URI values were not
printed.

The same test also passed the negative checks for a corrupt collection
artifact, missing PDF, invalid manifest, unsafe `acds` target, and unsafe
existing output conditions. No mock or substitute persistence was used.

The fixture change was intentional: PyMongo mutates the dictionary supplied
to `insert_one` by adding `_id`; the synthetic metadata writer now uses
BSON-aware serialization and asserts this behavior rather than failing on a
non-JSON-serializable `ObjectId`.

Syntax verification:

```powershell
python -m py_compile backend/services/phishing_backup_restore.py backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py
```

Result: passed (exit code 0).

## Not verified / remaining limitations

- This verifies an isolated Mongo logical export/restore, not a Mongo
  restart, process crash, host failure, backup restoration from external
  storage, or a live point-in-time snapshot.
- The quiescence procedure was not exercised against the user's running
  application or Mongo, by instruction. It is verified only through fresh
  isolated subprocesses/databases.
- A hard process crash after lock acquisition may leave the control lock.
  Locks are intentionally not auto-expired because that could reopen writes
  during a slow export. After inspecting the isolated control document and
  confirming no active work, recover it explicitly with:

```powershell
$env:PYTHONPATH='backend'; python backend/scripts/phishing_backup.py recover-lock --database <isolated-db> --owner <recorded-owner> --confirm-no-active-work
```

  The command refuses recovery without the confirmation flag or while active
  import/assistant work remains, and only removes the exact owner lock. No
  exactly-once or crash-recovery guarantee is claimed.

## Writer inventory and isolation boundary

The supported phishing scope is exactly the five manifest collections plus
`reports_metadata.json` and PDF filenames referenced by `incident_reports`.
`PhishingInvestigationStore` writes `phishing_investigations`,
`phishing_investigation_imports`, and case-embedded audit data;
`PhishingAgentStore` writes `phishing_investigation_agent_runs`; and
`IncidentReportGenerator` plus the report-delete route write
`incident_reports`, `reports_metadata.json`, and associated phishing PDFs.
These overlapping writers all check the same quiescence document.

The legacy `PhishingRepository`/`PhishingLocalStore` instead write
`backend/data/phishing_test_run_store.json` (`scans`, `threats`,
`activity_logs`) for the legacy scan/test-run workflow. The ransomware report
service writes `reports/ransomware/ransomware_reports_metadata.json`,
ransomware PDFs, and `ransomware_incident_reports`; none are included in this
phishing backup. Explicit local investigation mode writes
`PHISHING_INVESTIGATIONS_PATH` (default
`backend/data/phishing_investigations.json`) with `cases`, `imports`, and
`agent_runs`; it is an alternative persistence mode outside this Mongo CLI.
Those paths require their own backup procedure and are not included in the
phishing consistency claim.

The independent-process acceptance test now proves an overlapping Mongo
writer is blocked during quiescence and resumes after release. It also proves
that stale-lock recovery is explicit and refused while active work remains.
This does not cover arbitrary external filesystem writers or provide Mongo
snapshot isolation.
- Authentication users, application secrets, model/runtime artifacts and
  deployment configuration must be restored/provisioned separately.
- No Docker or browser verification was performed for this task.
- Local-model evaluation remains deferred and unverified.
- The product is not production-ready based on this evidence alone.

## Current repository state

Current HEAD at this update: `956ebf00ac5d77da174ac1575bf04cfbd6c406ef`.
Relevant uncommitted changes from this task are the backup service/CLI,
quiescence checks in the existing phishing and assistant stores, the report
generation gate, the isolated acceptance test, this handoff, and the
backup-gate note in `FINAL_DEMO_ACCEPTANCE.md`. The worktree also contains
pre-existing demo source, runtime data, reports and documentation changes;
none were discarded or cleaned.

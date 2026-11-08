# ACDS single-customer operator runbook

## Supported milestone

This runbook covers one customer-operated installation, one Mongo database,
and persistent incident-report storage. Response actions are recorded as
simulated only. The read-only investigation assistant is optional and is
explicitly unavailable when no local provider endpoint is configured.

The supported backup is a scoped, quiesced logical export. It is not a Mongo
point-in-time snapshot, full-system disaster recovery, or proof of host-crash
recovery. Docker/Compose installation remains blocked until the local Docker
Engine responds; the host rehearsal below is separate evidence.

## Configuration and installation

Use Windows with Python 3.12 for the verified host path. The container image
also selects Python 3.12, but Linux dependency/runtime acceptance is not
complete. Create secrets locally; never place real values in source control or
shell history.

    Copy-Item .env.example .env
    py -3.12 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-lock.txt
    .\.venv\Scripts\python.exe -m pip check
    Push-Location frontend
    npm ci
    npm run build
    Pop-Location

Required .env settings are MONGO_INITDB_ROOT_USERNAME,
MONGO_INITDB_ROOT_PASSWORD, and a unique 32-plus-character JWT_SECRET_KEY. Set
DB_NAME, ACDS_PROJECT_NAME, ports, ACDS_MONGO_VOLUME_NAME, ACDS_DATA_DIR,
ACDS_REPORTS_DIR, and ACDS_BACKUP_DIR for the installation. Keep all
AUTO_*_ENABLED settings false. Leave assistant provider URLs unset unless an
approved local provider is operated on the same trusted host.

For an empty database only, set BOOTSTRAP_ADMIN_ENABLED=true and provide a
policy-compliant bootstrap email/password through the protected environment
file. Start once, confirm login, then set the flag to false and restart the
backend. Never reuse a bootstrap password in an automation transcript.

Stop condition: do not start if required settings are missing, Mongo
authentication fails, the target database is acds when an isolated rehearsal
was intended, pip check fails, or any automatic-enforcement flag is true.

## Startup and health

### Verified host path

From the repository root, with authenticated Mongo settings loaded into the
process environment:

    $env:PYTHONPATH='backend'
    $env:PHISHING_INVESTIGATION_PERSISTENCE_MODE='mongo'
    $env:AUTO_QUARANTINE_ENABLED='false'
    $env:AUTO_BLOCK_SENDER_ENABLED='false'
    $env:AUTO_NOTIFY_ADMIN_ENABLED='false'
    .\.venv\Scripts\python.exe -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8000

Expected: GET http://127.0.0.1:8000/health returns 200 with database connected
and the phishing model loaded; authenticated login and protected investigation
routes work. Stop if health is not ready within 60 seconds or durable
persistence is unavailable. Do not enable a JSON fallback for a customer
installation.

### Compose path (not yet runtime-verified)

The base file keeps Mongo internal. Do not load the development override when
that isolation is required.

    docker compose -f docker-compose.yml config --quiet
    docker compose -f docker-compose.yml up -d --build
    docker compose -f docker-compose.yml ps

Expected: Mongo becomes healthy, then backend becomes healthy, then the
frontend starts. Stop if Docker Engine/builder probes fail, free space is below
5 GiB, configuration interpolation fails, or a service would reuse an
unintended project/volume. This command remains BLOCKED in current acceptance.

## Shutdown

Host: send Ctrl+C to the foreground Uvicorn process and wait for shutdown.
Compose:

    docker compose -f docker-compose.yml stop frontend backend mongo

Do not use down -v, volume prune, or delete report/backup directories.

## Quiesced backup

The CLI acquires the shared workflow quiescence gate, waits for active imports
and assistant runs to drain, blocks covered writers, exports records and report
files, writes checksums and schema/application versions, validates completeness,
and releases the gate. Use a new output directory each time.

    $stamp=Get-Date -Format 'yyyyMMdd-HHmmss'
    .\.venv\Scripts\python.exe backend\scripts\phishing_backup.py backup --output "D:\acds-backups\$stamp" --reports-dir $env:INCIDENT_REPORTS_DIR --database $env:DB_NAME --quiesce-timeout 30
    .\.venv\Scripts\python.exe backend\scripts\phishing_backup.py validate --backup-dir "D:\acds-backups\$stamp"

Expected: backup_complete=true with consistency=quiesced_logical_snapshot, then
valid_backup=true. A failed or incomplete export exits nonzero and must not be
treated as valid. If active work does not drain, stop and investigate; do not
remove the lock blindly. After a process crash, inspect active work and the
exact owner before using recover-lock with --confirm-no-active-work.

Back up the resulting directory using customer-approved access controls. It
contains sensitive case and email-derived evidence and is not encrypted by
ACDS.

## Isolated restore and verification

Restore only to a new database named acds_restore_<unique-id> and a new, empty
report directory. The CLI refuses the application database, a nonempty
database, or an existing report target.

    $target='acds_restore_'+[guid]::NewGuid().ToString('N')
    $reports="D:\acds-restores\$target"
    .\.venv\Scripts\python.exe backend\scripts\phishing_backup.py restore --backup-dir 'D:\acds-backups\<validated-backup>' --database $target --reports-dir $reports

Expected: restore_complete=true with verified=true. Before use, verify case
counts, evidence, imports, audit events, report associations, and PDF checksums;
run a fresh application process against the restored database/report directory.
Authentication users and secrets are excluded, so provision a new administrator
through the one-time bootstrap procedure.

Restored active assistant workers are abandoned. A case that was approved but
not executed is restored to response_pending; its prior approval remains
historical evidence but cannot authorize execution. A fresh authorized approval
is required before a simulated execution can be recorded.

## Upgrade

1. Record the current commit and configuration names; take and validate a
   quiesced backup.
2. Check out the approved release in a separate directory. Do not overwrite the
   active checkout or data.
3. Resolve/install the committed lock, run pip check, focused acceptance, and
   the frontend production build.
4. Validate configuration, start the candidate on unused ports and isolated
   storage, and verify login, one synthetic case, and its matching PDF.
5. Schedule the cutover only after the candidate passes. Preserve the previous
   code, database, reports, and backup until acceptance completes.

Stop on migration/index errors, model-load failure, durable-write failure,
missing report association, or any real-enforcement indication.

## Rollback

Stop only the failed candidate. Restart the previously recorded code revision
against its unchanged database/report paths when no incompatible writes have
occurred. If data rollback is required, restore the pre-upgrade backup into a
new database and report directory, verify it, provision authentication, and
point a separate application instance at that target. Never restore over the
existing database or reports. This is a forward-created isolated restore, not
an in-place downgrade.

## Backup scope and exclusions

Included: the shared investigation/case collection (including phishing,
credential, ransomware, and malware cases stored there), shared imports and
audit, assistant run traces, versioned phishing runbook knowledge,
incident-report metadata and associated PDFs, and credential login-event/alert/
action state. Checksums and collection indexes are recorded and restored.

Excluded: users, password hashes, JWT and other secrets, deployment
configuration, model artifacts, legacy JSON scan stores, explicit local-
fallback investigation files, legacy ransomware report storage, arbitrary
external files, Mongo server configuration, and host/volume backups. These
require separately controlled procedures. The backup does not prove Mongo
restart, machine-loss, external-media restoration, or cross-platform recovery.

## Milestone evidence (2026-11-09)

- Exact application checkpoint 81a0f6d9a6cd71eeb4a733929ec4580019715bb3
  was started from a detached clean worktree with Python 3.12 on loopback port
  18090, a fresh authenticated acds_handover_* database, and separate reports.
- Automated host checks passed: health/startup, login, authenticated import,
  persisted case/evidence, PDF generation/download, unauthenticated report 401,
  wrong association 404, and case/PDF reload from a fresh backend process.
- The synthetic message was not a positive detector result; attempts to record
  a true-positive decision, approve, and execute correctly returned 409. Those
  steps are not counted as successful workflow acceptance in this milestone.
- A real CLI backup/validate/restore of that isolated case passed. Restored case
  evidence matched, report association matched, and PDF SHA-256 matched.
- The authenticated Mongo backup suite passed 4 tests in 43.26 seconds. It also
  proved failed duplicate backup output exits nonzero, quiescence blocks an
  independent writer and resumes it, stale-lock recovery is explicit, restored
  workers are not resumed, and historical approval cannot execute until a fresh
  approval; the resulting execution remained simulated with no enforcement.
- Focused installation-source, phishing security/report, and investigation
  regressions passed 31 tests in 8.44 seconds. The explicit unconfigured-
  assistant regression passed separately (1 test in 5.93 seconds) and verified
  provider_unavailable without changing the case. The Compose checks are source
  configuration checks, not container runtime acceptance.
- Docker/Compose installation is BLOCKED by the previously recorded Engine
  timeout. Browser behavior is not agent-observed by this milestone. Clean
  dependency installation, Mongo crash recovery, host-loss recovery, and
  customer operational effectiveness remain unverified.

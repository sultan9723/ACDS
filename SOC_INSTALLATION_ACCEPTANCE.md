# ACDS Isolated Installation Acceptance

Date: 2026-11-04

## Scope and status

Target checkpoint: `ed93c58f88e36968988138bb1508d614f2ffecc0`.
Corrected candidate tested: `9a922ddfc1f9f9845f5d92e4a2c3db3431a39890` plus uncommitted report-association fixes in `backend/services/incident_report_generator.py`, `backend/services/phishing_investigation_service.py`, `backend/api/routes/threats.py`, `frontend/src/utils/api.js`, `frontend/src/components/Phishing/PhishingInvestigationPanel.jsx`, and focused tests. The working tree also contains pre-existing unrelated source, runtime, report, and documentation changes; they were not staged, reset, or discarded.

The running application and Mongo service were not restarted or reconfigured. Docker and browser acceptance were not performed.

## Committed inventory and configuration

The checkpoint includes `requirements.txt`, `pyproject.toml`, `frontend/package.json`, `frontend/package-lock.json`, `.env.example`, `backend/.env.example`, backend migrations, `backend/scripts/phishing_backup.py`, the backup service, and the tracked phishing model under `backend/ml/models`. There is no committed Python lockfile. Runtime `.env` files, generated reports/data, node_modules, and other working-tree artifacts were not copied into the release.

Configuration validation was exercised with the isolated process:

```powershell
$env:PYTHONPATH='backend'
python -c "import config.settings"
```

Without `JWT_SECRET_KEY`, import failed with the expected minimum-length configuration `RuntimeError`. With a synthetic 32-character secret, configuration import succeeded. Bootstrap administrator login against isolated Mongo returned HTTP 200; credentials were held in process memory and were not printed.

## Dependency set

The supported install inputs are the committed `requirements.txt`/`pyproject.toml` constraints, the Python 3.12 Linux x86_64 release-candidate `requirements-lock.txt`, and the committed frontend lockfile. The existing isolated Windows venv was reused; no global packages were changed. Docker wheel installation remains unverified.

Python version: 3.12.0 target for Linux x86_64; host validation environment was Windows-11 x86_64 (`AMD64`). Node.js: v24.16.0. npm: 11.13.0. Candidate versions:

```text
fastapi==0.162.0
uvicorn==0.54.0
pydantic==2.14.2
bcrypt==4.3.0
pymongo==4.19.0
motor==3.7.1
httpx==0.28.1
scikit-learn==1.7.2
numpy==2.2.6
pandas==2.3.2
joblib==1.6.0
pytest==9.2.0
pytest-asyncio==1.4.1.post1
```

The complete exact candidate set is committed in `requirements-lock.txt` (99 entries). It was reconciled against Linux CPython 3.12 package metadata without freezing unrelated global packages.

Exact checks:

```powershell
$py='C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe'
& $py -m pip check
& $py -c "import importlib.metadata as m; from pathlib import Path; lock={}; [lock.__setitem__(line.split('==',1)[0].lower(),line.split('==',1)[1]) for line in Path('requirements-lock.txt').read_text().splitlines() if line and not line.startswith('#') and '==' in line]; print('LOCK_ENTRIES='+str(len(lock))); print('LOCK_MISMATCHES='+repr([(k,v,m.version(k)) for k,v in lock.items() if m.version(k)!=v]))"
```

Result in the existing Windows venv: `No broken requirements found.` That venv comparison is historical and no longer represents the Linux candidate pins. A metadata-only Linux CPython 3.12 resolver completed with exit code 0 for all 99 candidate pins. The saved model was trained with scikit-learn 1.7.2; the Linux candidate pins that version. This is dependency metadata evidence, not proof of image installation or runtime inference.

Dependency resolution is verified at Linux metadata level without changing the running application environment. Linux wheel installation, image startup, and Docker workflow acceptance remain unverified because the Docker Engine is stopped.

Frontend install/build:

```powershell
cd frontend
npm ci --ignore-scripts
npm run build
```

Result: PASS. Vite 5.4.21, 2689 modules, 10.54s. npm reported 31 audit advisories (1 low, 18 moderate, 12 high); no dependency changes were made.

## Checkpoint versus corrected candidate

The exact checkpoint rehearsal was not a pass. A clean isolated startup/submission exposed Mongo `IndexOptionsConflict`: the runtime store created indexes with generated names while migration v012 owns `investigation_case_id` and `investigation_event_id`. A later disk-exhausted API run also produced an inconclusive result and must not be treated as checkpoint acceptance.

The candidate fixes are:

- `backend/services/phishing_investigation_service.py` uses the migration-owned index names when ensuring runtime indexes.
- Investigation submissions retain `include_response=False`, keeping response execution behind the persisted analyst decision/approval path.

Focused verification on the current source:

```powershell
$env:PYTHONPATH='backend'
$env:PYTHONDONTWRITEBYTECODE='1'
python -m pytest -q -p no:cacheprovider backend/tests/test_phishing_investigation_slice.py backend/tests/test_phishing_security_acceptance.py backend/tests/test_phishing_investigation_agent.py
```

Result: **41 passed, 5 warnings in 9.28s**.

Direct model smoke test loaded the checkpoint phishing model and returned `status=success`, `model_used=true`, and a phishing assessment for synthetic content. This validates model loading/inference only.

## Candidate runtime acceptance

The corrected candidate was run with a uniquely named authenticated Mongo database, a separate report directory, synthetic bootstrap credentials, an unused loopback port, and the assistant disabled. Existing services were not restarted. The earlier candidate submission reached HTTP 201 with persisted evidence after the index-name fix, but that initial run then exhausted the test volume; its end-to-end API result is **inconclusive**, not a pass.

After storage was restored, the candidate workflow was rerun with a fresh authenticated isolated Mongo database, separate report directory on `F:`, and loopback port `18081`. The backend process was started and stopped as a separate candidate process; the existing application was not restarted.

The bounded synthetic workflow command was:

```powershell
$env:MONGO_URI='mongodb://<in-memory-authenticated-uri>'
$env:DB_NAME='acds_install_accept_<guid>'
$env:BOOTSTRAP_ADMIN_ENABLED='true'
$env:BOOTSTRAP_ADMIN_EMAIL='install-admin-<guid>@example.com'
$env:BOOTSTRAP_ADMIN_PASSWORD='<in-memory-synthetic-password>'
$env:JWT_SECRET_KEY='<in-memory-32-character-secret>'
$env:ACDS_INSTALL_REPORT_DIR='F:\acds-install-reports-<guid>'
$env:ACDS_INSTALL_PORT='18082'
python .tmp/install_candidate_workflow.py
```

Credentials and the URI were supplied in memory and were not printed. Results: startup 200; login 200; `/auth/me` 200; import 201; persisted case detail 200; assignment 200; analyst classification 200; response approval 200; simulated execution 200; persisted final status `response_completed` and response `simulated_completed`; pre-restart detail 200; fresh-process detail 200 with evidence present.

The matching-PDF check on the earlier candidate was **BLOCKED** because the deferred path never requested reporting and the case had no `report_id`. This was a real workflow gap, not a generated or substituted report.

The uncommitted report fix was then verified with a fresh authenticated isolated Mongo database, separate report directory, and loopback ports `18082` and final rerun `18083`. Final results: report generation 200; deterministic persisted report association present; matching case-scoped PDF download 200 with `%PDF-` header; unauthenticated download 401; deliberately wrong case/report association 404; fresh-process case reload 200 with evidence; fresh-process matching PDF download 200 with `%PDF-` header. Final response remained `response_completed` / `simulated_completed`.

The report state is separate from response state. A focused failure-injection test persisted `report.status=failed`, preserved the response state, then retried successfully. Repeated generation returned the same deterministic report ID. Reports record the case version/update timestamp represented.

PDF content acceptance: the isolated API verified the matching association, authenticated download, `%PDF-` header, case-scoped path protection, and fresh-process repeat download. A bounded local check used `importlib.util.find_spec`/`Get-Command` for `pypdf`, `pdfplumber`, `PyPDF2`, `fitz`, `pdftotext`, and `pdftoppm`; none was available in the validated environment. Content extraction and visual rendering are therefore **BLOCKED**. The required extracted-field checks (case ID, evidence, analyst decision, simulated-response wording, and snapshot version/time) remain unverified; no PDF content pass is claimed from the header check alone.

The isolated authenticated Mongo backup/validation/restore suite was rerun against a fresh unique database:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<in-memory-authenticated-uri>'
$env:ACDS_MONGO_TEST_DB='acds_install_accept_<guid>'
python -m pytest -q -rs -p no:cacheprovider backend/tests/integration/test_phishing_backup_restore_mongo_acceptance.py
```

Result: **4 passed in 53.56s**. This covered BSON evidence, case/import/audit/assistant/report restoration, index recreation, PDF checksum association, CLI backup/validation/restore, unsafe/corrupt/missing input handling, and independent writer quiescence. It is a separate synthetic backup fixture, not proof that the candidate case’s missing report association is correct.

## Gate summary

| Gate | Result | Evidence |
|---|---|---|
| Configuration validation | PASS | Missing-secret failure and valid synthetic configuration import |
| Isolated dependency health | PASS | `pip check`; versions recorded above |
| Secure bootstrap/auth | PASS | Synthetic isolated admin login HTTP 200 |
| Frontend production build | PASS | `npm ci`; `npm run build` |
| Direct phishing model load/inference | PASS | `DetectionAgent` synthetic smoke test |
| Deferred-response/index/report fixes | PASS on corrected uncommitted candidate | 37 focused phishing/report tests passed; final isolated workflow rerun passed |
| Full candidate API workflow through simulated execution | PASS | Separate candidate process, authenticated isolated Mongo, synthetic import, assignment, classification, approval, and simulated execution |
| Matching investigation PDF | PASS on corrected uncommitted candidate | Authenticated generation/download, fresh-process download, wrong-association 404, and `%PDF-` validation |
| Fresh-process reload | PASS | Candidate process stopped and started again; case and evidence reloaded with HTTP 200 |
| Backup/validation/isolated restore | PASS | 4 Mongo acceptance tests passed in 53.56s on a fresh isolated database |
| Docker | BLOCKED/UNVERIFIED | Intentionally not run |
| Browser | BLOCKED/UNVERIFIED | Intentionally not run |
| Local investigation assistant | DEFERRED | Actual-model evaluation remains deferred |

## Limitations

This is an isolated-installation rehearsal, not a production-readiness or enterprise-readiness claim. It does not prove crash recovery, Mongo restart recovery, backup disaster recovery, browser behavior, Docker integration, or actual-model assistant judgment.

## Repeatable installation candidate configuration — 2026-11-04

The supported topology prepared on the current branch is a production-built
Nginx frontend, FastAPI backend, and authenticated MongoDB on an internal
Compose network. Mongo host publication is absent from the base file and is
available only through the explicit loopback development override. The
configuration accepts `ACDS_PROJECT_NAME`, `ACDS_BACKEND_PORT`,
`ACDS_FRONTEND_PORT`, `ACDS_MONGO_PORT`, `ACDS_DATA_DIR`,
`ACDS_REPORTS_DIR`, `ACDS_MONGO_VOLUME_NAME`, and `ACDS_PUBLIC_API_URL`.
Required Mongo root credentials and `JWT_SECRET_KEY` are required by Compose;
the backend enforces a 32-character minimum for the JWT secret. Values are
not printed or written to manifests. The existing masked administrator
bootstrap remains the supported initialization path.

The backend uses the committed Python 3.12 Linux lock candidate and the
saved phishing model is copied into the image; Linux installation, model
load, and inference remain **BLOCKED** because Docker Engine was unavailable.
The frontend image uses Node 20 Alpine for the Vite build and Nginx for
static serving. These image definitions were source-inspected only.

Current read-only preflight evidence:

- `Get-PSDrive C`: 8,471,019,520 bytes free (~7.89 GiB), above the 5 GiB
  stop threshold.
- A single bounded `docker version --format '{{.Server.Version}}'` probe
  timed out after 5 seconds; no Docker service record was returned.
- No image build, Compose startup, volume creation, application restart, or
  Mongo restart was performed.

The exact Docker validation, four-module workflow, isolated backend restart,
backup/restore, and matching-PDF checks remain runtime gates. Browser
acceptance remains blocked and actual-model evaluation remains deferred.

## Conclusive host backend verification — 2026-11-04

The verification executable was:

```text
C:\Users\DELL\AppData\Local\Programs\Python\Python312\python.exe
Python 3.12.0
```

Installed versions used by the test run:

```text
fastapi 0.104.1; httpx 0.27.2; bcrypt 4.3.0; passlib 1.7.4;
pymongo 4.19.0; motor 3.7.1; pytest 9.0.3; pytest-asyncio 1.4.0;
scikit-learn 1.9.1; numpy 2.5.3; pandas 3.0.6
```

`bcrypt` and `motor` match the committed lock; FastAPI, httpx, pytest,
pytest-asyncio, scikit-learn, numpy, and pandas do not. This is the existing
Windows host environment, not a repaired environment and not Linux/Docker
verification. The committed Python 3.12 Linux lock remains the intended image
candidate; no package was upgraded, downgraded, or installed for this run.

`python -m pip check` returned exit 1 because unrelated globally installed
packages (`langchain-core`, `langgraph`, `mcp`, `pydantic-settings`, and
`sse-starlette`) conflict with the host's older FastAPI dependency set. The
repository `.venv` was not substituted: it reports no broken requirements but
does not provide FastAPI metadata/imports.

Collection completed in 5.26s. The prior broad command appeared inconclusive
because its execution exceeded the tool command window and buffered output;
it was not evidence of an application deadlock. A bounded diagnostic run with
`-vv -s -o faulthandler_timeout=8` completed in 18.13s and identified three
failures in `backend/tests/test_ransomware_integration.py`: Windows cp1252
stdout could not encode the test's Unicode markers while warning that the
optional ransomware model files were absent. No assertion or worker deadlock
was involved. The correct diagnostic option is a numeric seconds value;
`8s` causes a pytest internal configuration error.

Conclusive intended non-Mongo host suite:

```powershell
$env:PYTHONPATH='backend'
$env:PYTHONDONTWRITEBYTECODE='1'
$env:PYTHONIOENCODING='utf-8'
$env:PYTHONUNBUFFERED='1'
$env:JWT_SECRET_KEY='verification-secret-32-characters-not-used'
python -u -m pytest -q -rs -o faulthandler_timeout=8 -p no:cacheprovider `
  backend/tests --ignore=backend/tests/integration
```

Result: **181 passed, 13 skipped, 14 warnings, exit 0, 16.83s**.
The saved collection line was `collected 193 items / 1 skipped`. The one
collection-level skip was the live-server `test_api_endpoints.py` module,
because `ACDS_API_BASE_URL`/`ACDS_API_TOKEN` and a running server were not
configured. The remaining **12 runtime skips** were six opt-in actual-model
assistant cases and six provider-evaluation cases because no local loopback
inference endpoint was configured. Thus 181 passed + 12 runtime skips = 193
collected items; the additional collection skip makes 13 reported skips.
`TestDataLoader`'s constructor produced a collection warning and was not a
skip or collected test item.

The selector ignores the dedicated Mongo integration directory, but still
runs deterministic integration-style files under module directories; those
do not require external Mongo. No Docker, model runtime, application
restart, or external service was used.

## Four-module PDF content acceptance — 2026-11-04

Saved pytest output reconciles as 193 collected test items, one
collection-level skip for `backend/tests/test_api_endpoints.py`, and 12
runtime skips. The result is 181 passed + 12 runtime skips = 193 collected;
the one collection skip makes 13 skipped outcomes in the final summary.
`TestDataLoader` was only a collection warning because its constructor made
pytest ignore that class; it was not a skip.

Focused command:

```powershell
$env:PYTHONPATH='backend'; $env:PYTHONDONTWRITEBYTECODE='1'; $env:PYTHONIOENCODING='utf-8'; $env:JWT_SECRET_KEY='verification-secret-32-characters-not-used'; python -u -m pytest -q --tb=short -p no:cacheprovider backend/tests/test_four_module_pdf_content.py
```

Result: **2 passed, 1 warning, exit 0, 6.30s**. Isolated synthetic phishing,
credential-stuffing, ransomware, and malware cases were checked through the
shared generator and persisted local case/service path for case/module/source/
event association, detector mode, evidence, analyst decision, response state,
snapshot version, and explicit non-enforcement wording. A `SUPERSECRET` marker
was absent. Generated PDFs stayed in pytest temporary directories.

Text verification: **PASS for this focused regression** using a stdlib decoder
for ReportLab ASCII85/Flate streams. Independent PDF extractors and renderers
were unavailable, so visual layout/readability is **UNVERIFIED**. Docker,
browser, detector-effectiveness, restart/crash-recovery, and local-model
evaluation remain unverified/deferred.

## Live submission failure follow-up — 2026-11-04

The frontend/backend host probes returned HTTP 200, but a sanitized synthetic
`POST /api/v1/threats/investigations` returned **503** with
`Durable phishing investigation write failed`. No partial case from that
request was found. Authenticated Mongo ping succeeded, the quiescence lock was
absent, and the application database already had the migration-compatible
investigation indexes.

The live backend is Docker-backed and its OpenAPI schema is missing current
import routes that exist in the checked-out source. The current host service
successfully wrote through the same authenticated Mongo path, and this focused
isolated-Mongo check passed:

```powershell
python -u -m pytest -q --tb=short -p no:cacheprovider `
  backend/tests/integration/test_phishing_mongo_acceptance.py::test_mongo_write_reuses_migration_named_indexes
```

Result: **1 passed, 1 warning, exit 0, 4.73s**, using a unique authenticated
`acds_acceptance_<guid>` database. The source fix is already present; the
running backend must load the current image/source before the browser
submission can be retested. No restart was performed under the acceptance
constraints. Browser submission remains **FAIL**, not passed.
## Backend-only runtime update attempt — 2026-11-04

Current HEAD at verification: `1bdfd5e147b7c677e990fa2936c001fb6a282f3e`.
The working tree already contained unrelated source, runtime-data, generated,
and documentation changes; none were discarded. C: had **7.85 GiB** free,
above the 5 GiB build floor.

The effective Compose configuration uses project `acds`; the backend build
context is `C:\ACDS` with `backend/Dockerfile`, and backend source is copied
into the image (`COPY ./backend /app`). Only `data` and `data/demo-reports`
are bind-mounted, so a successful image build is required to load current
backend source.

Exact command run once:

```powershell
docker compose --progress plain build backend
```

Docker emitted only `Image acds-backend Building`. After the bounded overall
window (approximately 15 minutes) there was no Dockerfile stage, layer, or
underlying error output. The same build session was stopped with exit code 1
after the final bounded diagnostic poll. No `compose up`, backend recreation,
Mongo restart, volume operation, or frontend change was performed.

Read-only live checks afterward: `/health` returned `healthy`, with database
`acds` configured and connected and the ML model healthy. The live OpenAPI
still contained `/api/v1/threats/investigations` but did **not** contain
`/api/v1/threats/investigations/import`; this is the pre-update runtime, not
evidence that the current source is loaded. Browser submission remains **FAIL**
pending a successful backend-only rebuild/recreate and user retest.

# Final local demo acceptance

Date: 2026-10-30
Branch: `demo/recruiter-verification`
Commit at start: `32c0f9a` (`checkpoint phishing and credential demo workflows`)

This is a local demo acceptance record, not a production-readiness decision. No malware was executed and no quarantine, blocking, process termination, deletion, or real enforcement was enabled.

## Scope and changes

Inspection covered source, `requirements.txt`, `pyproject.toml`, frontend/backend manifests and lockfiles, Docker Compose files, `backend/Dockerfile`, and existing handoffs/audits. README files were not read.

Existing uncommitted work includes malware, ransomware, phishing/dashboard, and credential-stuffing demo source/tests, runtime data, reports, and handoff artifacts. This session changed only relevant source/config/documentation:

- Added `frontend/.eslintrc.cjs` using ESLint recommended core, React JSX-runtime, and React Hooks rules.
- Removed dead imports/state/helpers, fixed the undefined Ransomware action key, stabilized hook dependencies, and replaced one irregular whitespace character. No lint rule was disabled or weakened and application files were not ignored.
- Added one line-scoped `react-hooks/exhaustive-deps` explanation for the intentional once-on-mount credential refresh.
- Reconciled the host bcrypt installation to `4.3.0`; Docker files/images were not changed or rebuilt.
- Updated `FINAL_DEMO_ACCEPTANCE.md` and `DEMO_RUNBOOK.md`.

No reset, push, deployment, discard, runtime-data cleanup, or report cleanup was performed.

## Automated host evidence

Backend command, after bcrypt reconciliation:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py backend/tests/ransomware_detection/unit/test_ransomware_detection_module.py backend/tests/ransomware_detection/integration/test_ransomware_workflow.py backend/tests/test_response_action_status.py backend/tests/security/test_auth_hardening.py backend/tests/security/test_demo_admin.py backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/phishing_detection/test_demo_api_acceptance.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_phishing_live_workflow.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_dashboard_metrics.py -q
```

Result: **115 passed, 8 warnings** in 20.12 seconds. Warnings were dependency/model-version warnings, not failures.

Frontend commands from `C:\ACDS\frontend`:

```powershell
node tests/phishing-investigation-ui.test.cjs
node tests/credential-stuffing-demo.test.cjs
node tests/dashboard-metrics.test.cjs
npm.cmd run lint
npm.cmd run build
```

Results:

- Phishing UI: **2 passed**.
- Credential-stuffing UI wiring: **passed**.
- Dashboard metrics: **4 passed**.
- ESLint: **passed with 0 errors and 0 warnings**.
- Production build: **passed**; existing Browserslist-age and bundle-size warnings remain.

The lint command was not weakened: it remains `eslint . --ext js,jsx --report-unused-disable-directives --max-warnings 0`.

## Dependency evidence

Installed frontend packages were checked with `npm ls --depth=0`; notable versions include ESLint `8.57.1`, React `18.3.1`, Vite `5.4.21`, and Axios `1.13.6`, satisfying the declared ranges.

Host commands:

```powershell
python -m pip install "bcrypt>=4.0.1,<5.0.0"
python -c "import bcrypt,fastapi,httpx,starlette; print('bcrypt', bcrypt.__version__); print('fastapi', fastapi.__version__); print('starlette', starlette.__version__); print('httpx', httpx.__version__)"
python -m pip check
```

Version output:

- bcrypt `4.3.0` - satisfies `>=4.0.1,<5.0.0`.
- FastAPI `0.104.1` - satisfies `>=0.104.0`.
- Starlette `0.27.0` and httpx `0.27.2` - compatible with the current TestClient path; the known httpx `0.28+` incompatibility is not present.

`pip check` remains non-zero because unrelated globally installed packages require conflicting `pydantic`, `anyio`, `uvicorn`, and `starlette` versions (`langchain-core`, `langgraph`, `mcp`, `pydantic-settings`, and `sse-starlette`). No project manifest was weakened to hide those conflicts.

## Docker evidence - not performed

The `docker` executable and Docker Compose `v5.1.4` are installed. Docker Engine access failed with permission denied for `npipe:////./pipe/docker_engine`. Therefore login/protected endpoints, four-module Docker scenarios, runtime persistence, PDF association, feedback, and backend-restart retrieval are **unverified**. No container was started, stopped, rebuilt, or restarted.

## Browser evidence - not performed

Browser-control discovery returned no browser or app surfaces. No click-through was performed, and no browser pass is claimed.

## User-reported evidence - not counted

Existing handoffs contain prior session claims about Docker/browser workflows. They were used for recovery context only and were not counted as fresh acceptance evidence. No new user-reported runtime evidence was supplied.

## Remaining blockers

1. `pip check` remains non-zero due to unrelated global environment conflicts.
2. Docker Engine access is unavailable, so live protected API, persistence/restart, and PDF checks are pending.
3. Browser control is unavailable, so click-through and responsive/accessibility interaction checks are pending.
4. Optional malware, ransomware, and credential-stuffing model artifacts remain unavailable; their demos use explicitly labeled heuristic/rule-based behavior.

The product is **not production-ready** and is not marked as such by this document.

## Security acceptance gate

The scoped phishing security acceptance now has **5 focused tests passing**
for token rejection, streaming import limits, actor identity, proposal
approval binding, authenticated/path-contained PDF access, and the
single-organization role boundary. See
[SOC_SECURITY_ACCEPTANCE.md](SOC_SECURITY_ACCEPTANCE.md) for the role matrix,
commands, and code-inspection limits. The isolated writer/quiescence gate is
PASS; live-instance rehearsal, Docker/browser verification, crash/snapshot
recovery, backup encryption/authentication restoration, and deferred
local-model evaluation remain BLOCKED or DEFERRED. Single-organization
multitenant isolation is a future capability, not a pilot gate. Current HEAD remains
`9a922ddfc1f9f9845f5d92e4a2c3db3431a39890`.

## Backup/restore gate (current local evidence)

The isolated authenticated Mongo backup/restore acceptance passed **4 tests**
using a unique non-`acds` database. It verified case/import/audit/assistant
trace/report data, index recreation, nested BSON evidence, PDF checksum
association, and rejection of corrupt, missing, invalid, and unsafe inputs.
See [SOC_BACKUP_RESTORE_HANDOFF.md](SOC_BACKUP_RESTORE_HANDOFF.md) for the
exact sanitized command and result. This does not verify an atomic live
snapshot, crash recovery, Docker/browser operation, authentication-secret
restoration, or local-model evaluation.

The backup CLI and quiescence gate are present in the working tree. An
independent-process writer was blocked during quiescence and resumed after
release; explicit stale-lock recovery was verified in the isolated database.
This supported procedure was not exercised against the running application or
Mongo. Pilot gates PASS locally: scoped backup validation, isolated restore,
writer blocking/resume, and role-boundary tests. Future/blocked gates include
live operational rehearsal, Mongo snapshot/crash recovery, encrypted backup
handling, authentication/configuration restoration, Docker/browser
verification, and deferred local-model evaluation. Current HEAD remains
`9a922ddfc1f9f9845f5d92e4a2c3db3431a39890`.

## Installation acceptance addendum — 2026-11-04

The corrected release candidate is `9a922ddfc1f9f9845f5d92e4a2c3db3431a39890`; target checkpoint `ed93c58f88e36968988138bb1508d614f2ffecc0` remains distinct. The working tree also contains uncommitted report-association fixes and pre-existing source, runtime, report, and handoff changes listed by `git status`; none were discarded.

Candidate-only evidence, using a fresh authenticated `acds_install_accept_<guid>` Mongo database, separate report directory, and loopback port `18081`:

- Focused phishing/index/deferred-response tests: **41 passed, 5 warnings in 9.28s**.
- Candidate startup: **PASS**; migrations 001–012 completed and model loading logged successfully.
- Login and `/auth/me`: **PASS** (HTTP 200).
- Import: **PASS** (HTTP 201), with persisted case/evidence.
- Assignment, analyst classification, response approval, and simulated response: **PASS** (HTTP 200 each).
- Final state: `response_completed`; response state: `simulated_completed`.
- Fresh candidate process reload: **PASS** (HTTP 200, evidence present).
- Isolated Mongo backup/validation/restore and safety suite: **4 passed in 53.56s**.
- Matching investigation PDF on the pre-fix candidate: **BLOCKED** because reporting was never requested by the deferred path.
- Matching investigation PDF after the uncommitted fix: **PASS** on isolated authenticated Mongo. Final rerun used loopback port `18083`; generation/download returned 200 with a `%PDF-` header, unauthenticated access returned 401, wrong report association returned 404, and a fresh candidate process downloaded the same associated report successfully. Report failure/retry and duplicate-safe deterministic association passed focused tests without changing completed response status.

The earlier disk-exhausted checkpoint API result remains inconclusive and is not counted as a checkpoint pass. Docker and browser acceptance remain unverified; local-model evaluation remains deferred. This record does not declare production or enterprise readiness.

## Release-candidate reproducibility addendum — 2026-11-04

The corrected candidate is `0eb26f393b4d3f88bd928421657313239d303adf` plus the later Docker-alignment changes. `requirements-lock.txt` now records 99 Python 3.12 Linux x86_64 candidate pins; metadata-only Linux resolution completed with exit code 0. The existing Windows venv reported no broken requirements, but Docker wheel installation and runtime remain unverified.

The saved phishing model loaded and performed direct synthetic inference with `model_used=true`; the local investigation assistant/model evaluation remains deferred. The generated report was downloaded with a matching case association and `%PDF-` header, but field extraction and visual rendering remain **unverified** because no PDF extraction/rendering tool was available. Browser acceptance remains open, Docker remains unverified, and this document does not declare production readiness.

## Credential workflow addendum — 2026-11-04

The credential-stuffing slice uses the shared authenticated import, case, audit,
queue, approval, simulated-response, and report path. Focused backend coverage
passed **45 tests** after enforcing analyst/admin classification permissions;
rendered credential UI coverage passed **1 test**, and the existing phishing
rendered checks passed **3 tests**. An authenticated isolated Mongo credential
acceptance passed **1 test** against a fresh non-`acds` database, including
unique indexes, event-time detection, duplicate import recovery, fresh service
reload, evidence/provenance, and matching report generation. The shared Mongo
and backup acceptance suites passed **13 tests** in a separate isolated run.

Credential-specific independent-process race, credential backup/restore replay,
Docker, and browser walkthrough remain unverified. Actual credential model
evaluation is not claimed; the acceptance uses persisted explicit rule-based
detection mode for synthetic login events. Failed-login patterns are not
presented as confirmed compromise, and all response actions remain simulated.

## Shared stale-worker closure addendum — 2026-11-04

The prior 12-pass/1-fail shared Mongo result was reproduced as
`test_mongo_stale_worker_cannot_overwrite_newer_recovery`. The failure was in
the timing of the acceptance harness: the recovery worker could start before
the first persisted lease expired, so it did not become owner and the old
worker could still complete. The test now coordinates on persisted claim and
lease state with bounded deadlines rather than arbitrary sleeps; its stale
worker assertion is unchanged.

Evidence: the individual test passed once in 23.05s and three additional
fresh-database repetitions passed (25.55s, 24.36s, 24.40s). The original
shared order then passed **13 tests with 1 warning in 136.86s**. The fresh
authenticated isolated credential acceptance passed **4 tests in 35.34s**.
The focused backend regression set passed **45 tests with 9 warnings in
14.32s**. The warning is the existing FastAPI `regex` deprecation in the
reports route. No product feature or enforcement behavior was added.

This closes the demonstrated shared acceptance-harness defect. It does not
establish browser, Docker, crash-recovery, production, or enterprise
readiness; actual credential-model evaluation remains deferred.

## Ransomware workflow addendum — 2026-11-04

The ransomware slice now has an authenticated versioned behavioral telemetry
import into the shared investigation/case, audit, approval, simulated-response,
and PDF services. Focused workflow tests passed **7 tests with 1 warning**;
the isolated authenticated Mongo workflow passed **2 tests in 10.12s**,
including independent-process duplicate imports, fresh service reload,
quiesced backup, isolated restore, replay idempotency, and restored approval
safety. The cross-module host regressions passed **104 tests with 9 warnings**.

The local ransomware model artifact is absent, so heuristic mode was observed;
model-based ransomware effectiveness remains deferred. Browser, Docker,
Mongo restart/crash recovery, and visual PDF acceptance remain unverified.
The workflow uses detector-only orchestrator mode until the existing shared
analyst decision and approval gates authorize a simulated response. No real
enforcement is enabled.

The follow-up reliability run passed **3 isolated Mongo tests in 31.31s**,
covering independent-process assignment stale conflicts, approval/execution
races, proposal invalidation, and one persisted simulated-execution audit
entry. Rendered ransomware UI checks passed **2 tests**; ESLint and the
production build passed. PDF text extraction remains unverified because no
local extraction tool was available. Browser and Docker acceptance remain
unverified.

## Credential reliability addendum — 2026-11-04

Credential reliability acceptance is **PASS** on a fresh authenticated,
isolated Mongo database: **4 passed in 36.57s**. It covered independent
process duplicate imports, event-time/out-of-order and overlapping windows,
payload conflicts, assignment and approval/execution races, proposal
invalidation, credential backup/quiescence/restore, replay idempotency, and
post-restore approval safety. Credential events, alerts, response
recommendations, shared imports/cases/audits, reports, and PDFs were included
in the verified backup scope.

Focused regressions remained **45 passed, 9 warnings**. The broader shared
The earlier shared Mongo regression was **12 passed, 1 failed, 1 warning**
because the existing email stale-worker test observed both workers completing
where it expects a `StateConflict`; that superseded result is resolved by the
shared stale-worker closure addendum below. Browser and Docker acceptance
remain unverified, and actual credential-model evaluation remains deferred.

## Docker acceptance addendum — 2026-11-04

Docker compatibility was checked for release candidate `0eb26f393b4d3f88bd928421657313239d303adf`. C: had 10.96 GB free. The Docker CLI was present, but the bounded `docker version` probe timed out after five seconds and `com.docker.service` was stopped. No isolated Compose project, build, container, volume, or existing service was touched. See [SOC_DOCKER_ACCEPTANCE.md](SOC_DOCKER_ACCEPTANCE.md). Docker/Linux workflow acceptance remains **BLOCKED**.

For checklist classification, the browser walkthrough is **user-reported complete, not agent-observed**. PDF association/download and `%PDF-` header checks are confirmed; PDF text-field extraction and visual inspection remain unverified. Actual-model evaluation remains deferred. Docker/Linux dependency metadata resolution now passes for the Python 3.12 pinned lock, but Linux wheel installation, image startup, and workflow acceptance remain blocked by the stopped Docker Engine.

## Malware workflow addendum — 2026-11-04

The authenticated malware telemetry workflow passed its focused local checks:
9 backend tests, 1 warning; one authenticated isolated Mongo acceptance test
in 21.16s; two rendered frontend checks; ESLint; and the production build.
The Mongo run covered independent-process assignment/approval/execution races,
proposal invalidation, fresh service-instance reload, matching report association,
quiesced backup, isolated restore, and replay-safe restored simulated state.

The first Mongo run exposed and fixed a shared PDF defect where malware cases
were mapped to the phishing report type and null email fields caused generation
failure. The corrected report path is covered by the passing Mongo test.
Actual detector execution is heuristic/rule-based because the malware model
artifact is absent. Browser, Docker, visual PDF, Mongo restart/crash recovery,
and detector-effectiveness acceptance remain unverified. No real malware or
enforcement action was used.

## Pilot closeout — 2026-11-06

Tested source revision: `1bdfd5e147b7c677e990fa2936c001fb6a282f3e`. The working
tree contains additional uncommitted source, test, and documentation changes;
results below are not claims about the commit in isolation.

The phishing retest is **USER-REPORTED**, not agent-observed. It is recorded as
user evidence and is separate from automated test results. No browser click-
through, screenshot, console inspection, or network-panel inspection was
performed by the agent, so unobserved browser checks remain **UNVERIFIED**.

Automated/host evidence: focused PDF/history tests passed (5), rendered
frontend tests passed (7), lint passed, and the production build passed.
The isolated host API workflow and extracted PDF content were tested with
synthetic data. These results do not establish browser or Docker acceptance.

Docker installation remains **BLOCKED**: the single 10-second Docker Engine
probe timed out without returning a server version. Builder, Compose startup,
four-module container execution, and container restart persistence were not
run. Visual PDF inspection and actual local-model evaluation remain
unverified/deferred. The product is not marked production-ready.

## Four-module integrated pilot matrix — 2026-11-04

The following results are fresh authenticated isolated-Mongo runs. Each module
used a unique `acds_acceptance_<guid>` database and a separate temporary report
directory; no run targeted `acds` and Mongo was not restarted.

| Module | Import/detection/evidence | Queue/detail and controls | PDF/backup/reload | Result |
|---|---|---|---|---|
| Phishing | Email import, persisted detector evidence, idempotency, conflicts, failure/recovery | Assignment races, analyst decisions, proposal-bound approval, one simulated execution, auth/wrong-report checks | Shared backup/restore/replay and fresh-instance checks | **PASS: 13 tests, 1 warning, 121.35s** |
| Credential stuffing | Login-event import, event-time windows, duplicates, out-of-order and overlapping batches | Assignment/approval/execution races, proposal invalidation, audit and permissions | Credential backup/restore, replay, historical approval safety, matching report | **PASS: 4 tests, 39.51s** |
| Ransomware | Behavioral telemetry import, detector-only orchestration, persisted evidence/mode | Assignment stale conflict, approval/execution race, proposal invalidation, shared case controls | Quiesced backup/restore, replay, restored approval safety, matching report | **PASS: 3 tests, 28.21s** |
| Malware | Metadata/behavior import, actual detector smoke test, heuristic mode, ordinary/suspicious/failed semantics | Shared case detail, assignment, classification, approval-gated simulation | Matching report, quiesced backup/restore, replay, independent worker races | **PASS: 1 Mongo test, 22.32s; focused host 9 passed** |

The exact Mongo command shape was reused for each file, with credentials held in
memory and never printed:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'; $env:ACDS_MONGO_TEST_URI='<authenticated local URI>'; $env:ACDS_MONGO_TEST_DB='acds_acceptance_<guid>'; $env:PYTHONPATH='backend'; $env:PYTHONDONTWRITEBYTECODE='1'; C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider <module integration test file>
```

Shared module isolation is supported by source and tests: cases carry explicit
`case_type`, import processing carries explicit `event_kind`, report generation
maps malware/ransomware/credential/phishing types separately, and queue/detail
responses use persisted case IDs. The security suite verifies unauthorized
case operations and wrong report association rejection. A single same-database
four-module concurrency run was not separately performed; the evidence above
is four fresh isolated module runs plus the shared cross-module regression set.

## PDF verification status

The acceptance suites verified report association, generated/downloadable PDF
responses, and restored PDF files/checksums where their fixtures cover them.
Text extraction for all four module PDFs was **UNVERIFIED**: no `pypdf`,
`pdfplumber`, `PyPDF2`, `fitz`, `pdftotext`, `pdfinfo`, `mutool`, or `qpdf` was
available, and no persistent generated PDFs were present outside the isolated
test directories. Visual inspection was also **UNVERIFIED**. Therefore case
identity, detector mode, evidence, analyst decision, and simulated-response
wording were not claimed from PDF text; they remain verified only in persisted
case/report metadata and API/service assertions.

## Backup scope and remaining blockers

The shared quiesced backup covers the four workflows' shared import, case,
audit, assistant, report metadata, and report files. Legacy malware/ransomware
`malware_scans`, `ransomware_scans`, and general `threats` collections, plus
legacy demo-run collections, are not in that scoped phishing backup and are
not claimed recovered by this pilot. Browser, Docker, Mongo restart/crash
recovery, visual/PDF-text acceptance, and detector effectiveness remain open.
This is not a production-readiness or enterprise-readiness decision.

## Repeatable pilot installation addendum — 2026-11-04

The current branch now contains a parameterized pilot Compose topology:
image-built frontend and FastAPI backend, authenticated Mongo on the
internal network, persistent configurable data/report paths, backend/Mongo
healthchecks, and the existing masked administrator bootstrap. Mongo host
access is only in the explicit development override. Real enforcement flags
default to false; no LLM runtime is required.

Automated source/config checks passed: YAML parsing, Python settings compile,
35 focused backend tests, 11 rendered frontend scripts, ESLint, and the Vite
production build. C: remained above the 5 GiB safety threshold. Docker Engine
acceptance is **BLOCKED**: one bounded `docker version` probe timed out after
5 seconds and no Docker service was available, so no image, container, volume,
or application service was touched. Linux dependency installation, model
loading inside the image, four-module container workflow, isolated container
restart, and Docker backup/restore remain unverified. Browser acceptance stays
user-reported, not agent-observed; PDF visual/text extraction and actual-model
evaluation remain unverified/deferred. Legacy backup exclusions remain open.

## Conclusive backend suite addendum — 2026-11-04

Using `C:\Users\DELL\AppData\Local\Programs\Python\Python312\python.exe`
(Python 3.12.0) with UTF-8 output, the intended host suite passed **181
tests**, skipped **13**, emitted **14 warnings**, and exited 0 in 16.83
seconds. Collection completed in 5.26 seconds. The skips were one
unconfigured live-server module and twelve explicitly opt-in local-model
cases without a loopback inference endpoint.

The earlier three failures were Windows cp1252 encoding errors in legacy
ransomware test status printing; they were not product assertion failures or
execution hangs. `pip check` remains a host-environment **FAIL** due to
unrelated global package conflicts and is not being repaired here. Lockfile
alignment and Docker/Linux installation remain unverified.

## Four-module PDF content acceptance — 2026-11-04

Saved pytest output reconciles as 193 collected test items, one
collection-level skip for `backend/tests/test_api_endpoints.py`, and 12
runtime skips. Therefore 181 passed + 12 runtime skips = 193 collected; the
additional collection skip makes 13 skipped outcomes in the final summary.
`TestDataLoader` only generated a collection warning because its constructor
made pytest ignore that class; it was not a skip.

Focused command:

```powershell
$env:PYTHONPATH='backend'; $env:PYTHONDONTWRITEBYTECODE='1'; $env:PYTHONIOENCODING='utf-8'; $env:JWT_SECRET_KEY='verification-secret-32-characters-not-used'; python -u -m pytest -q --tb=short -p no:cacheprovider backend/tests/test_four_module_pdf_content.py
```

Result: **2 passed, 1 warning, exit 0, 6.30s**. Synthetic records for all
four modules passed shared-generator and persisted-case checks for association,
actual mode, evidence, analyst decision, response state, snapshot, and
simulated/recommended/logged wording. No credential or unrelated marker content
appeared.

Text status: **PASS for the focused regression** using a stdlib ReportLab
stream decoder. Independent PDF extraction tools were unavailable. Visual
status: **UNVERIFIED** because no renderer was available; clipping, wrapping,
pagination, and readability were not claimed. Docker, browser,
detector-effectiveness, and actual local-model evaluation remain blocked or
deferred as previously recorded.

## Operator walkthrough status — 2026-11-04

The current read-only host probes returned HTTP 200 for the frontend at
`http://127.0.0.1:5173` and backend `/health` at port 8000. This is service
availability evidence only. The Windows Chrome control binding stopped before
navigation because it could not determine the current browser URL safely. No
login, import, case mutation, PDF download, screenshot, console inspection, or
network-panel inspection was performed by the agent. There is no new
user-observed result in this session. Four-module browser acceptance remains
**UNVERIFIED**; the exact manual checklist is in `SOC_BROWSER_ACCEPTANCE.md`.

The reported synthetic email submission failure was separately reproduced at
the live API: `POST /api/v1/threats/investigations` returned HTTP 503 with
`Durable phishing investigation write failed`. No partial case from that
request was found. Current source and an authenticated isolated-Mongo
index-compatibility regression pass, but the live backend OpenAPI is stale
relative to the source. Browser submission is therefore **FAIL pending a
normal backend image/source reload**; no restart was performed. Downstream
browser acceptance remains **BLOCKED**.

The subsequent read-only Compose inspection confirmed backend source is baked
into the image, with only data and report directories bind-mounted. A bounded
`docker compose build backend` did not complete and was stopped at the build
process only; no service, Mongo volume, report directory, frontend, or project
identity was changed. Health remained healthy, but the live OpenAPI still
lacked `/api/v1/threats/investigations/import`. Current backend code is not
confirmed loaded, and browser submission remains **FAIL** pending a successful
backend-only rebuild/recreate and retest.

## Phishing detector smoke benchmark — 2026-11-06

The existing evaluation path was inspected in
`backend/services/phishing_dataset.py`, `backend/services/phishing_test_run_service.py`,
`backend/services/phishing_evaluation.py`, and `backend/ml/phishing_service.py`.
The saved model is `backend/ml/models/phishing_model.pkl`; the configured
threshold remains `0.35`. No model, threshold, service, or runtime data was
changed.

No configured local labeled dataset was present. The loader therefore used its
code-defined `curated_builtin_fallback` (`5` phishing and `3` legitimate
records). The model metadata identifies training data as
`zefang-liu/phishing-email-dataset`, but the fallback records have no split,
source provenance, or overlap proof relative to training. This result is a
**smoke benchmark, not a held-out evaluation**.

Exact command used:

```powershell
$env:PYTHONPATH='backend'; @'
import json
from services.phishing_dataset import PhishingDatasetLoader, SCENARIO_VERSION
from services.phishing_evaluation import evaluate_phishing_prediction, summarize_phishing_evaluations
from ml.phishing_service import PhishingDetectionService
loader = PhishingDatasetLoader(dataset_path='__missing_local_dataset_for_smoke__')
samples = loader.select_scenario('phishing_examples', SCENARIO_VERSION).samples + loader.select_scenario('legitimate_examples', SCENARIO_VERSION).samples
service = PhishingDetectionService()
results = []
for sample in samples:
    prediction = service.predict(sample['content'])
    evaluation = evaluate_phishing_prediction(sample['expected_label'], prediction['is_phishing'], prediction['confidence'])
    results.append({'sample_id': sample['dataset_record_id'], 'subject': sample['subject'][:80], 'expected_label': sample['expected_label'], 'predicted_label': evaluation['predicted_label'], 'confidence': prediction['confidence'], 'outcome': evaluation['outcome']})
summary = summarize_phishing_evaluations([{'success': True, 'evaluation': evaluate_phishing_prediction(r['expected_label'], r['predicted_label'] == 'phishing', r['confidence'])} for r in results])
print(json.dumps({'samples': len(results), 'phishing': sum(r['expected_label'] == 'phishing' for r in results), 'legitimate': sum(r['expected_label'] == 'legitimate' for r in results), 'confusion_matrix': summary['confusion_matrix'], 'precision': summary['precision'], 'recall': summary['recall'], 'misclassifications': [r for r in results if r['outcome'] in {'false_positive', 'false_negative'}]}, indent=2))
'@ | python -
```

The script selected version `1.0` `phishing_examples` and
`legitimate_examples`, ran `PhishingDetectionService.predict()` on all eight
unique labeled records, and computed metrics with
`evaluate_phishing_prediction()` / `summarize_phishing_evaluations()`.

Results:

```text
samples: 8 (5 phishing, 3 legitimate)
TP=3, TN=2, FP=1, FN=2
false positives: 1
false negatives: 2
precision: 0.75 (75.0%)
recall: 0.60 (60.0%)
threshold: 0.35
model loaded: yes; model type: TF-IDF + Logistic Regression
```

Sanitized misclassifications:

- `PDS-B6EDBA1955B6D44E` — “Microsoft 365 password expiration notice” —
  phishing predicted legitimate, confidence `0.298` (false negative).
- `PDS-D009D7B7C29C7A2B` — “Invoice payment required immediately” — phishing
  predicted legitimate, confidence `0.285` (false negative).
- `PDS-F17957A790331AFC` — “Your Amazon.com order has shipped” — legitimate
  predicted phishing, confidence `0.9284` (false positive).

The first failure pattern to investigate is the borderline phishing false
negative pattern: account/payment urgency messages scoring just below the
current threshold. The legitimate transactional-order false positive should
be investigated next for lexical over-weighting. This is diagnostic guidance,
not a threshold-change recommendation and not evidence of customer detection
effectiveness. The benchmark is too small and non-independent to support
production performance claims.

## Repository fixture benchmark and independence audit — 2026-11-06

The training notebook (`ml_training/phishingmodel.ipynb`) loads
`zefang-liu/phishing-email-dataset`, then performs an 80/20 stratified
`train_test_split(random_state=42)` before fitting. The saved model metadata
reports the same dataset and 14,920 training / 3,730 test samples. The actual
training corpus and split records are not present in this checkout.

The traceable local evaluation source was `backend/tests/test_data_loader.py`:
14 code-defined fixtures (8 phishing, 6 legitimate). Its module comment says
the samples are realistic examples based on common patterns, but it contains
no dataset IDs, split manifest, hashes, or proof that they were excluded from
the model's training corpus. Exact and normalized-content near-duplicate
checks (SequenceMatcher threshold `0.85`) against the production curated
fallback found zero exact pairs and zero near pairs. A cross-check against the
actual training records was impossible because those records are absent.
Therefore this is a **smoke benchmark, not a verified held-out evaluation**.

Exact command:

```powershell
$env:PYTHONPATH='backend'; @'
import json, re
from difflib import SequenceMatcher
from services.phishing_dataset import PhishingDatasetLoader
from ml.phishing_service import PhishingDetectionService
from services.phishing_evaluation import evaluate_phishing_prediction, summarize_phishing_evaluations
from tests.test_data_loader import PHISHING_SAMPLES, LEGITIMATE_SAMPLES
samples = []
for i, sample in enumerate(PHISHING_SAMPLES): samples.append({'source': 'backend/tests/test_data_loader.py', 'id': f'test-phishing-{i+1:02d}', 'label': 'phishing', **sample})
for i, sample in enumerate(LEGITIMATE_SAMPLES): samples.append({'source': 'backend/tests/test_data_loader.py', 'id': f'test-legitimate-{i+1:02d}', 'label': 'legitimate', **sample})
loader = PhishingDatasetLoader(dataset_path='__missing_local_dataset_for_smoke__')
fallback = loader._load_records()
normalize = lambda value: re.sub(r'\s+', ' ', str(value).lower()).strip()
key = lambda sample: normalize(sample['subject']) + ' | ' + normalize(sample['sender']) + ' | ' + normalize(sample['content'])
all_samples = [{'source': 'curated_builtin_fallback', 'id': sample['dataset_record_id'], 'label': sample['expected_label'], **sample} for sample in fallback] + samples
exact, near = [], []
for i, left in enumerate(all_samples):
    for right in all_samples[i+1:]:
        left_key, right_key = key(left), key(right)
        if left_key == right_key: exact.append((left['source'], left['id'], right['source'], right['id']))
        elif SequenceMatcher(None, left_key, right_key).ratio() >= 0.85: near.append((left['id'], right['id']))
service = PhishingDetectionService(); rows = []
for sample in samples:
    prediction = service.predict(sample['content'])
    evaluation = evaluate_phishing_prediction(sample['label'], prediction['is_phishing'], prediction['confidence'])
    rows.append({'id': sample['id'], 'subject': sample['subject'][:80], 'label': sample['label'], 'predicted': evaluation['predicted_label'], 'confidence': prediction['confidence'], 'outcome': evaluation['outcome']})
summary = summarize_phishing_evaluations([{'success': True, 'evaluation': evaluate_phishing_prediction(row['label'], row['predicted'] == 'phishing', row['confidence'])} for row in rows])
print(json.dumps({'exact_pairs': exact, 'near_pairs': near, 'metrics': summary['confusion_matrix'] | {'precision': summary['precision'], 'recall': summary['recall']}, 'misclassifications': [row for row in rows if row['outcome'] in {'false_positive', 'false_negative'}]}, indent=2))
'@ | python -
```

The script imported `PHISHING_SAMPLES` and `LEGITIMATE_SAMPLES`, ran the
current `PhishingDetectionService.predict()` at the configured threshold, and
used `evaluate_phishing_prediction()` / `summarize_phishing_evaluations()`.
It also compared normalized subject/sender/content strings between the
repository fixtures and `curated_builtin_fallback`.

Results at the unchanged threshold `0.35`:

```text
samples: 14 (8 phishing, 6 legitimate)
TP=7, TN=2, FP=4, FN=1
precision: 0.6364 (63.64%)
recall: 0.875 (87.5%)
model loaded: yes
```

Sanitized misclassifications:

- `test-phishing-08` — “DocuSign: Document Ready for Signature” — missed
  phishing, confidence `0.1435`.
- `test-legitimate-01` — “Your Amazon.com order has shipped” — false alert,
  confidence `0.5976`.
- `test-legitimate-02` — “Your monthly statement is ready” — false alert,
  confidence `0.6838`.
- `test-legitimate-04` — “Weekly Newsletter: Tech Updates” — false alert,
  confidence `0.4678`.
- `test-legitimate-05` — “Your flight confirmation - AA1234” — false alert,
  confidence `0.3831`.

The false-alert pattern should be investigated first: four legitimate
transactional/newsletter messages were flagged, suggesting lexical or URL
feature over-weighting. The single DocuSign miss is the next pattern to
review. No alternate threshold comparison was run because 14 non-independent
fixtures are insufficient for a defensible trade-off, and no untouched final
set exists. The live threshold remains unchanged.

## Synthetic phishing challenge set — 2026-11-06

Added `test_cases/phishing_synthetic_challenge.json` with eight newly authored
inert samples: one legitimate and one phishing example for each of
`document_signing`, `account_notice`, `receipt`, and `newsletter`. Every
record has a stable ID, label, scenario, rationale, synthetic sender, and only
`.test` links where links are needed. No customer data or external delivery is
involved. `test_cases/evaluate_phishing_synthetic_challenge.py` runs the
existing detector; it does not alter the model or threshold.

Exact command:

```powershell
$env:PYTHONPATH='backend'; python test_cases/evaluate_phishing_synthetic_challenge.py
```

Result at the unchanged threshold `0.35`:

```text
samples: 8 (4 phishing, 4 legitimate)
TP=4, TN=3, FP=1, FN=0
precision: 0.80 (80.0%)
recall: 1.00 (100.0%)
```

Scenario results:

| Scenario | Samples | False positives | False negatives |
|---|---:|---:|---:|
| document signing | 2 | 0 | 0 |
| account notices | 2 | 0 | 0 |
| receipts | 2 | 1 | 0 |
| newsletters | 2 | 0 | 0 |

The only misclassification was `SYN-RECEIPT-LEG-001`, a synthetic legitimate
receipt predicted phishing with confidence `0.8725`. This is a **synthetic
challenge set**, not a real-world benchmark or held-out evaluation. The live
threshold remains unchanged; no retraining, threshold comparison, Docker
retry, or runtime change was performed.


## Local pilot freeze - 2026-11-08

Tested parent: `9f84ea76fb59b7f8e5851a0839766fd61c7f698a`; tests used that
checkout plus the scoped credential UTC/provenance/reconciliation fixes,
regressions and challenge harnesses in the commit containing this addendum.
The prior HEAD alone is not credited with these results. Other working-tree
changes remain excluded and preserved. This is a local scoped checkpoint,
not a clean installation or production-readiness claim.

| Gate | Status | Evidence |
|---|---|---|
| Malware offline comparison | PASS as experiment; candidate DEFERRED | 9 synthetic cases: baseline FP=3/FN=3; candidate FP=0/FN=5; no live adoption |
| Detector failure safety | PASS automated | failed case persisted; import failed=1/completed=0; no safe verdict or response execution |
| Credential order/approval preservation | PASS automated | 3 fresh Mongo databases; 12 events/3 alerts/1 case each; 7 equality assertions; late-event evidence preserves exact approval and prior audits |
| Focused module regressions | PASS automated | 42 passed, 6 warnings, 8.82s; exit 0; includes shared ransomware workflow and UTC serialization regression |
| Credential + malware Mongo | PASS automated | 5 passed, 1 warning, 40.20s; exit 0; fresh authenticated databases and test report directories |
| Host startup/API | PRIOR automated evidence | installation/host workflow notes; no services started/restarted in this closeout |
| Phishing browser retest | USER-REPORTED | existing SOC_BROWSER_ACCEPTANCE.md operator evidence; no new agent observation |
| Docker installation | BLOCKED | prior 10-second Engine timeout; no retry |
| Visual PDFs, browser remainder | UNVERIFIED | no new rendering or browser interaction |
| Actual local-model evaluation | DEFERRED | no model/runtime installation |
| Crash recovery, full-system recovery | UNVERIFIED | fresh-instance reload and scoped logical restore do not establish these |

Exact bounded commands, from C:\ACDS:

```powershell
python test_cases/run_pilot_closeout.py --seconds 90 test_cases/evaluate_credential_import_order.py
python test_cases/run_pilot_closeout.py --seconds 60 test_cases/evaluate_malware_candidate.py
python test_cases/run_pilot_closeout.py --seconds 60 test_cases/evaluate_malware_synthetic_challenge.py
python test_cases/run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --timeout=60 -o faulthandler_timeout=45 backend/tests/test_credential_investigation_workflow.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_malware_investigation_workflow.py backend/tests/test_malware_demo.py backend/tests/test_phishing_investigation_slice.py backend/tests/test_ransomware_investigation_workflow.py
python test_cases/run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --timeout=60 -o faulthandler_timeout=45 backend/tests/integration/test_credential_workflow_mongo_acceptance.py backend/tests/integration/test_malware_workflow_mongo_acceptance.py
```

The planned `backend/tests/test_malware_detection.py` does not exist; the actual
malware workflow/demo files above were used. Final aggregate tests had no skips.
Earlier four credential Mongo skips were caused by excessive generated database
name length; corrected fixture names enabled real execution. Initial failures
and the later passing results are retained in local .tmp logs, excluded from the
commit. Results were captured to completion using bounded child processes.

Executable: `C:\Users\DELL\AppData\Local\Programs\Python\Python312\python.exe`,
Windows AMD64 Python 3.12.0. Versions: pytest 9.0.3, pymongo 4.19.0, motor 3.7.1,
FastAPI 0.104.1, httpx 0.27.2, pydantic 2.5.0, scikit-learn 1.9.1. This environment
is not the pinned release environment. Warnings include model training version
1.7.2 versus installed sklearn 1.9.1, plus Pydantic/multipart deprecations.
Dependency reproducibility and supported-version model inference remain release
limitations. No dependencies were installed or changed. C: free space: 9.02 GiB.

Prior verified host procedure (reused evidence, not a new startup pass): set
process-local authenticated MONGO_URI with authSource=admin, a fresh isolated DB_NAME,
separate INCIDENT_REPORTS_DIR, synthetic bootstrap admin credentials and JWT secret;
start `python -m uvicorn main:app --host 127.0.0.1 --port <unused>` from backend;
point a separate loopback frontend's VITE_API_URL at that backend's /api/v1.
Existing host notes record health/login, import, persisted detail, approval,
simulated execution and matching PDF checks. Keep the assistant provider unset;
no scheduler/enforcement enablement is part of these steps. Historical temporary
startup scripts are not committed installation tooling. Full reproducible startup
from this new checkpoint remains unverified; consult SOC_INSTALLATION_ACCEPTANCE.md.

Backup scope inspected in `phishing_backup_restore.COLLECTIONS`: shared cases,
imports, audit, assistant runs and incident reports, plus credential login events,
alerts and response recommendations; associated report files/checksums are included.
Use the existing quiesced CLI procedure and restore only into an empty isolated DB
and separate new report directory. This is scoped logical recovery, not an atomic
live snapshot. Users/secrets/Mongo roles/configuration/model artifacts are excluded;
legacy JSON incidents, legacy module histories/feedback/training stores, unrelated
reports and writers outside these collections remain excluded. Credential restore
uses a synthetic PDF-byte fixture for checksum/replay safety; it does not establish
PDF visual/content correctness. Malware integration uses the existing report path.

The local checkpoint excludes secrets, generated results/PDFs, runtime stores,
node_modules and unrelated source. Candidate work and failure injection remain
separate from production detector configuration. No production readiness claim.

Final run evidence: `.tmp/closeout_utc_fixed_shared.log` (runner exit 0, 12.31s),
`.tmp/closeout_utc_fixed_mongo.log` (runner exit 0, 42.66s),
`.tmp/closeout_freeze_replay.log` (exit 0, 6.23s),
`.tmp/closeout_freeze_candidate.log` (exit 0, 4.97s), and
`.tmp/closeout_freeze_failure.log` (exit 0, 4.14s). No skips in these pytest runs.
The added fresh-detector UTC replay assertion initially failed (1 failed/3 passed);
the final five-test Mongo run includes that assertion and passes after fixing
naive UTC serialization. Previously shifted stored snapshots are not migrated.

These tests ran on the existing dirty checkout, not a clean release installation.
Unrelated prior changes (including orchestrator deferred-response and demo BSON
serialization changes) remain outside this checkpoint. Passing shared tests can
depend on that working-tree context; this scoped commit alone is not a clean-tree
acceptance claim. Frontend files were not changed and frontend checks were not
rerun. Concurrent episode reconciliation versus analyst audit updates is not
established by the sequential approval-preservation replay; retain that as a gap.

## Four-module local pilot final recheck - 2026-11-08

Tested code revision: `3bb38c4e6772fbe688ff2bb4aed42f1a20ea2e7b`, descended
from `9f84ea76fb59b7f8e5851a0839766fd61c7f698a`. That checkpoint already contains
the credential reconciled-episode evidence fix, UTC normalization/serialization,
source ID preservation, focused tests, credential/malware synthetic fixtures and
evaluation harnesses, and acceptance updates. This follow-up checkpoint records
completed reruns; it does not duplicate or alter those code changes. The unrelated
dirty-tree context described above remains present and excluded from this commit.

Exact commands, using the existing Python executable/version recorded above,
from C:\ACDS (stdout/stderr saved to the named local logs):

```powershell
python test_cases/run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --timeout=60 -o faulthandler_timeout=45 backend/tests/test_credential_investigation_workflow.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_malware_investigation_workflow.py backend/tests/test_malware_demo.py backend/tests/test_phishing_investigation_slice.py backend/tests/test_ransomware_investigation_workflow.py > .tmp/pilot_recheck_shared.log 2>&1
python test_cases/run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --timeout=60 -o faulthandler_timeout=45 backend/tests/integration/test_credential_workflow_mongo_acceptance.py backend/tests/integration/test_malware_workflow_mongo_acceptance.py > .tmp/pilot_recheck_mongo.log 2>&1
python test_cases/run_pilot_closeout.py --seconds 90 test_cases/evaluate_credential_import_order.py > .tmp/pilot_recheck_order.log 2>&1
python test_cases/run_pilot_closeout.py --seconds 60 test_cases/evaluate_malware_synthetic_challenge.py > .tmp/pilot_recheck_failure.log 2>&1
```

| Automated check | Result | Exit / duration |
|---|---|---|
| Focused credential, malware, phishing and ransomware regressions | 42 passed, 6 warnings; no skips | 0 / pytest 8.49s, runner 11.52s |
| Credential + malware authenticated isolated Mongo | 5 passed, 1 warning; no skips | 0 / pytest 43.23s, runner 45.86s |
| Credential chronological/reverse/split-batch replay | All seven comparison assertions pass; 12 events, 3 alerts, 1 case per fresh database; 13th-event evidence refresh preserves exact approved response and prior audit IDs | 0 / 8.08s |
| Malware three scored samples + injected failure | Ordinary PE and benign packed metadata falsely alert; suspicious metadata alerts; failure remains detection_failed, failed=1/completed=0, no safe verdict or execution | 0 / 5.11s |

Known detector limitation: **ordinary PE executables can trigger malware alerts**.
These are metadata-only heuristic findings, not confirmed infections. The three
scored samples produce 2 false alerts and 0 misses; injected failure is excluded
from accuracy counts. This small synthetic challenge is not real-world detection
effectiveness. The separate nine-case candidate comparison above is prior evidence,
not rerun here. The candidate remains offline; live rules/thresholds are unchanged.

Host startup reference (instructions only, not executed in this recheck): reuse
the validated host environment; securely supply process-local Mongo authentication,
an explicit isolated DB_NAME, separate INCIDENT_REPORTS_DIR and synthetic admin/JWT
configuration using the existing bootstrap procedure. Set ENFORCEMENT_ENABLED=false
and leave INVESTIGATION_AGENT_PROVIDER unset. From backend, start
`python -m uvicorn main:app --host 127.0.0.1 --port <unused-backend-port>`.
From frontend, set VITE_API_URL to `http://127.0.0.1:<unused-backend-port>/api/v1`
and run `npm run dev -- --host 127.0.0.1 --port <unused-frontend-port> --strictPort`.
Do not reuse occupied ports or application data. This is a local development host
procedure, not production deployment or newly verified clean installation.

Backup scope remains shared investigations/imports/audit/assistant traces/report
metadata, credential events/alerts/response recommendations, and associated PDF
files/checksums. Use the existing enforced quiesced backup/validation/isolated-restore
procedure; authentication users/secrets, model artifacts, configuration, legacy
JSON/module histories and unrelated reports remain excluded. Passing scoped Mongo
restore tests does not establish full-system recovery or a consistent live snapshot.

Browser observations remain **USER-REPORTED**, not agent-observed. Docker remains
**BLOCKED** by the previously recorded Engine timeout; no retry. Actual-model
evaluation remains **DEFERRED**. Unobserved browser steps, visual PDF inspection,
clean installation, host/Mongo crash recovery and detector effectiveness remain
**UNVERIFIED**. Existing dependency-version mismatch warnings and concurrent audit
reconciliation limitations remain open. No frontend changes/checks or service
restarts occurred. No new features, enforcement or production-readiness claim.

Only this recheck addendum is newly staged; pre-existing unrelated acceptance
edits remain unstaged. The checkpoint inherits the verified code/tests/fixtures
from 3bb38c4. Generated logs/PDFs, runtime data, secrets and node_modules are excluded.

## Final defect sweep - 2026-11-08

Tested revision before this scoped fix: `5c1a6031619542c0f55d5db781a3068e3a499ccd`.
The isolated host stack was not running: short probes to `127.0.0.1:8017`,
`:18082`, `:5174`, and `:18083` returned `WinError 10061` (connection refused).
No service was restarted. Therefore live login/session refresh, cross-module
import and refresh, PDF download/layout, and browser click-through are blocked or
unverified below; prior API evidence is reused where explicitly unchanged.

| Feature | Result | Evidence | Fix or remaining blocker |
|---|---|---|---|
| Auth/token rejection and protected assistant route | PASS automated; live UNVERIFIED | 31 backend tests, including auth hardening, report access, and provider-unavailable assistant; 4 warnings | Live login/session refresh requires the isolated host stack |
| Queue/import/detail rendered flows | PASS rendered source checks | 20 frontend tests across queue, phishing import/detail, credential, ransomware, malware, assistant, dashboard and labels | API persistence after browser refresh remains unverified without runtime |
| Credential evidence replay | PASS automated | Prior fresh-Mongo chronological/reverse/split replay: seven comparisons equal; approved response preserved after late evidence | No new runtime check; prior evidence reused |
| Four-module persisted evidence/reload | PASS prior automated host/Mongo evidence; live UNVERIFIED | Prior module regressions and isolated Mongo checks; no current ports available | Browser/runtime retest remains blocked |
| PDF association/freshness/content | PASS prior API/text extraction; visual UNVERIFIED | Prior regeneration regression and extracted case/decision/simulated outcome; no visual renderer available | Live download and visual layout require runtime/tooling |
| Failed detection and action labeling | PASS | Malware failure harness persists `detection_failed`; 8 focused UI label/assistant checks pass | No enforcement enabled |
| Dashboard degraded state | FIXED and PASS | Before fix, degraded synthetic state rendered ?No active threats are currently reported?; regression now requires degraded wording and no ?Protected? | Changed fallback to explicit unavailable posture |
| Activity-log failure state | FIXED and PASS | Before fix, `is_threat: false` on an error/failure could render `SAFE`; synthetic regression now returns `UNKNOWN` | Missing/failed state no longer defaults safe |
| Simulated resolution wording | FIXED and PASS | Before fix, synthetic simulated resolution rendered ?Threat resolved automatically?; rendered regression now requires non-enforcement wording and execution mode | UI now says resolution recorded and enforcement is not implied |
| Assistant unavailable/no case mutation | PASS automated; live UNVERIFIED | Provider-unavailable API test now asserts case equality before/after; assistant UI checks pass | No configured provider; live panel requires runtime |
| Browser observations | USER-REPORTED only | Existing `SOC_BROWSER_ACCEPTANCE.md` record | No agent-observed browser session |
| Docker installation | BLOCKED | Previously recorded Docker Engine timeout | No retry |

Exact final-sweep commands and results:

```powershell
python test_cases/run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --timeout=60 -o faulthandler_timeout=45 backend/tests/security/test_auth_hardening.py backend/tests/test_phishing_security_acceptance.py backend/tests/test_phishing_investigation_agent_api.py backend/tests/test_dashboard_metrics.py backend/tests/test_four_module_pdf_content.py
# 31 passed, 4 warnings, exit 0; runner 13.06s

node --test frontend/tests/phishing-case-queue-rendered.test.cjs frontend/tests/phishing-email-import-rendered.test.cjs frontend/tests/credential-login-investigation-rendered.test.cjs frontend/tests/ransomware-investigation-rendered.test.cjs frontend/tests/malware-investigation-rendered.test.cjs frontend/tests/phishing-investigation-agent-ui.test.cjs frontend/tests/dashboard-metrics.test.cjs frontend/tests/pilot-log-labels.test.cjs
# 20 passed, exit 0; 4.68s

npm run lint
# exit 0; no findings
npm run build
# exit 0; existing chunk-size warning only; 7.92s
```

Scoped files are the three label components, the dashboard test, the assistant
no-mutation assertion, and the synthetic rendered label test. Malware rules,
thresholds, detector behavior, persistence, and response gates were unchanged.
No generated PDFs, runtime data, secrets, Docker operations, model downloads,
or service restarts were performed. This remains a local pilot, not a production
readiness claim.

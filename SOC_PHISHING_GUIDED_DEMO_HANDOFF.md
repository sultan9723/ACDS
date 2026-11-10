# Phishing guided demo handoff

## Scope

This revision adds a bounded one-click synthetic phishing walkthrough over the existing authenticated import, investigation, analyst decision, proposal approval, simulated-response, and PDF services. The assistant is explicitly disabled for this path and no host enforcement is available or invoked.

The two fixed fixture records are `SYN-ACCOUNT-LEG-001` and `SYN-ACCOUNT-PHI-001`, schema/fixture version `1.0`. They are imported with `data_scope: demo`; the normal phishing queue excludes that scope by default, while the selected case remains available through its case ID.

## Runtime behavior

The routes are authenticated and role-limited to analyst/admin:

- `POST /api/v1/threats/phishing/demo-runs` with `{ "request_key": "<client-generated bounded key>" }`
- `GET /api/v1/threats/phishing/demo-runs/current`
- `GET /api/v1/threats/phishing/demo-runs/{run_id}`
- `POST /api/v1/threats/phishing/demo-runs/{run_id}/stop`

The run is persisted in `phishing_demo_runs` with a unique actor/request key and a sparse single active slot. The worker feeds the fixtures through `PhishingInvestigationService.import_batch`, then waits for the analyst to classify the selected case as true positive and approve the exact response proposal. Existing `execute_response` and `generate_report` are then used. Stop is cooperative; persisted cases and imports are retained. A run whose worker is no longer present and whose heartbeat is stale is surfaced as `interrupted`, not as completed or safe.

Backup includes the coordination collection and restores active demo workers as interrupted so an old worker cannot resume. This preserves the demo’s records without carrying executable worker state across restore.

## Verification

All commands were run from `C:\ACDS` unless noted.

| Command | Result |
|---|---|
| `python -m py_compile backend/api/routes/threats.py backend/services/phishing_investigation_service.py backend/services/phishing_backup_restore.py backend/database/migrations/versions/v014_phishing_guided_demo.py backend/services/phishing_test_run_service.py` | PASS |
| `$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_phishing_guided_demo.py backend/tests/phishing_detection/test_demo_api_acceptance.py -q --disable-warnings --maxfail=1` | PASS: 4 passed, 6 warnings, 9.81s |
| `$env:PYTHONPATH='backend'; python -m pytest backend/tests/phishing_detection/test_phishing_product_workflow.py -q --disable-warnings --maxfail=1` | PASS: 8 passed, 2 warnings, 4.44s |
| `node --test tests/phishing-email-import-rendered.test.cjs tests/phishing-investigation-agent-ui.test.cjs tests/phishing-investigation-ui.test.cjs tests/phishing-guided-demo-rendered.test.cjs` from `frontend` | PASS: 9 passed |
| `npm run lint` from `frontend` | PASS: zero findings with the existing command |
| `npm run build` from `frontend` | PASS: Vite production build; only existing Browserslist and chunk-size warnings |
| `$env:ACDS_MONGO_TEST_URI=<masked in process>; $env:ACDS_MONGO_ACCEPTANCE='1'; $env:ACDS_MONGO_TEST_DB=acds_acceptance_guided_<unique>; $env:PYTHONPATH='backend'; python -m pytest backend/tests/integration/test_phishing_guided_demo_mongo_acceptance.py -q --disable-warnings --maxfail=1` | PASS: 2 passed, 1 warning, 19.17s. The fixture generated a fresh `acds_acceptance_guided_*` database, authenticated with existing local credentials, spawned independent processes for duplicate Start and stale/stop writes, checked queue exclusion, completed the human-gated flow, generated a real PDF, and restored into a separate isolated target. |

The Mongo run asserted one durable run for two identical independent Start requests, rejected an old worker after ownership takeover and after Stop, excluded demo cases from the normal queue, preserved the completed run/case through restore, and restored the run without an active slot or executable response state. The PDF assertion verified a real `%PDF-` artifact and report metadata `threat_id == case_id`. Text extraction was not run because no `pypdf`, `PyPDF2`, `pdfplumber`, `fitz`, or `pdftotext` tool is installed; content-level PDF inspection remains unverified.

The read-only host preflight found `http://127.0.0.1:8000/health` responding with HTTP 200, but the live `/openapi.json` did not contain the new guided-demo routes, so that process is an older runtime and was not restarted. Port `5173` was unreachable. Browser click-through is therefore blocked; manual URL when the current frontend is loaded: `http://127.0.0.1:5173`.

The guided service unit tests use an isolated local JSON store and a deterministic fake detector to exercise coordination, gates, idempotency, stop behavior, and persistence boundaries. They do not establish Mongo concurrency or browser acceptance. The API acceptance run used the repository’s existing backend import configuration and passed; it was not a Docker test.

## Remaining gates

- Mongo independent-process acceptance for the new `phishing_demo_runs` indexes and active-slot race: PASS as recorded above.
- The user-observed browser walkthrough remains the acceptance authority; no browser automation was performed here because the frontend was unreachable and the live backend was stale.
- Docker installation/Compose acceptance remains blocked by the previously recorded Docker Engine timeout.
- The assistant remains optional and unconfigured; no actual-model evaluation is claimed.
- The existing model/detector and response services are reused; this demo does not establish customer detection effectiveness or production readiness.

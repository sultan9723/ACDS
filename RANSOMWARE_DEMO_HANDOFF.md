# Ransomware demo handoff

## Current state

The safe ransomware demo now has two fixed versioned scenarios: ordinary file activity and suspicious encryption-like activity. Each scenario sends inert command descriptions through the existing ransomware orchestrator and persists the complete original event outputs, detection/explainability/response stages, run ID, scenario provenance, detection mode, and safe response metadata in `ransomware_demo_runs`. Historical runs return the persisted evidence; missing runs return HTTP 404.

The current checked model directory contains no ransomware model artifact. The actual detector therefore reports `model_used: rule_based`, and demo runs label the mode `heuristic`. No files are encrypted, binaries executed, hosts isolated, processes terminated, or hashes blocked. Response actions remain simulated/recommended through the existing safe response service.

## Current repair: defects found and fixes

The earlier `SECONDARY_MODULE_AUDIT.md` authentication statement was stale for the current branch: `backend/main.py` includes the ransomware router and `backend/api/routes/ransomware.py` declares a router-wide `Depends(get_current_user)`. The current demo URLs and payloads are:

- `GET /api/v1/ransomware/demo/scenarios`
- `POST /api/v1/ransomware/demo/runs` with `{"scenario_id": "...", "scenario_version": "v1"}`
- `GET /api/v1/ransomware/demo/runs`
- `GET /api/v1/ransomware/demo/runs/{run_id}`
- Matching report flow: `POST /api/v1/ransomware/reports/generate`, then `GET /api/v1/ransomware/reports/{report_id}/download`

Concrete defects found:

1. `RansomwareDemoService` returned the dictionary passed to Mongo after `insert_one`, and historical responses returned stored documents directly. Real BSON `_id` values, including nested values, could trigger FastAPI serialization errors.
2. `RansomwareList` loaded catalog and history with `Promise.all`; a history failure could disable the available scenario selector. It also used one generic error state.
3. After a new run, the list passed a raw event to the details panel instead of the run-associated row, which could omit run/scenario identity.
4. `ResponseActionsPanel` retained history/report state when the selected incident changed, allowing a previous incident's PDF metadata to remain visible.
5. The compact demo was hidden behind the legacy scanner tab, which was the default view. The three-layer scanner is now an advanced diagnostics disclosure while the persisted scenario workspace opens first.
6. The report generator called a generic detector score an “ML threat score” even for `rule_based` detections. Reports now show “Threat Score” with the actual mode and use “File And Detector Evidence”.

Fixes were limited to the existing workflow: recursive JSON-safe demo serialization, independent catalog/history loading, run-associated event rows, stale report reset, compact default presentation, and truthful report wording. The existing inert scenarios and services were reused. No enforcement path was enabled.

## Changed files

- `backend/services/ransomware_demo_service.py` — versioned scenarios and persisted run orchestration.
- `backend/api/routes/ransomware.py` — authenticated ransomware router and demo run/history endpoints.
- `backend/tests/test_ransomware_demo.py` — schema, auth, detector, persistence, missing-model, missing-run, and PDF checks.
- `frontend/src/utils/api.js` — authenticated demo API helpers.
- `frontend/src/components/Ransomware/RansomwareList.jsx` — compact scenario/run/event investigation workspace.
- `frontend/src/components/Ransomware/ThreeLayerDetectionScanner.jsx` and `frontend/src/components/Dashboard/ThreeLayerDetectionDashboard.jsx` — token headers for existing ransomware requests.
- `frontend/src/pages/RansomwareModule.jsx` and `frontend/src/components/Ransomware/RansomwareThreatDetails.jsx` — truthful mode/score wording.

## Exact checks

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_ransomware_demo.py -q
```

Result: **4 passed, 2 warnings**.

Combined ransomware regression:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_ransomware_demo.py backend/tests/ransomware_detection/unit/test_ransomware_detection_module.py backend/tests/ransomware_detection/integration/test_ransomware_workflow.py backend/tests/test_response_action_status.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_phishing_live_workflow.py backend/tests/test_credential_stuffing_demo.py -q
```

Result: **71 passed, 2 warnings**. The post-change phishing, credential, auth, dashboard, and live workflow regression command passed **54 tests, 8 warnings**. Frontend credential, phishing, and dashboard tests passed; the production build passed with existing Browserslist and bundle-size warnings.

## Dependency and artifact checks

Installed versions observed: bcrypt 5.0.0, passlib 1.7.4, FastAPI 0.104.1, and ReportLab 5.1.0. The manifests declare bcrypt `<5.0.0`; the installed bcrypt is therefore a reported environment mismatch and was not changed automatically. The checked model directory contains `phishing_model.pkl` but no ransomware model artifact.

## Verification limits

The route/API and service tests are automated and use inert command descriptions. Docker-backed verification and browser click-through were not performed. The existing Docker Engine access limitation remains; no Docker or browser behavior is claimed.

Latest focused repair test:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_ransomware_demo.py -q
```

Result: **5 passed, 2 warnings**. This includes exact catalog/run/history/report URLs and payloads, auth rejection, ordinary and suspicious execution, real BSON `ObjectId` insertion plus nested history reload, missing-run/report 404s, and matching PDF association.

Current combined regression command:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py backend/tests/ransomware_detection/unit/test_ransomware_detection_module.py backend/tests/ransomware_detection/integration/test_ransomware_workflow.py backend/tests/test_response_action_status.py backend/tests/security/test_auth_hardening.py backend/tests/security/test_demo_admin.py backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/phishing_detection/test_demo_api_acceptance.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_phishing_live_workflow.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_dashboard_metrics.py -q
```

Result: **117 passed, 8 warnings**.

Additional current frontend checks from `C:\ACDS\frontend`:

```powershell
node tests/ransomware-demo-ui.test.cjs
npm.cmd run lint
npm.cmd run build
```

Result: ransomware UI wiring passed; ESLint passed with zero errors/warnings; production build passed with existing Browserslist-age and bundle-size warnings.

The focused tests are host `FastAPI TestClient` evidence, not Docker or browser evidence. No live scenario click-through, container rebuild, restart persistence check, or visual PDF review was performed. The current model artifact remains absent, so the demo's detection mode is heuristic/rule-based. The report metadata retains the legacy `ml_threat_score` compatibility field, but presentation and PDF wording now use the explicit detector mode and do not claim ML for rule-based runs.

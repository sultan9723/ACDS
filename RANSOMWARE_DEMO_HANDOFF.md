# Ransomware demo handoff

## Current state

The safe ransomware demo now has two fixed versioned scenarios: ordinary file activity and suspicious encryption-like activity. Each scenario sends inert command descriptions through the existing ransomware orchestrator and persists the complete original event outputs, detection/explainability/response stages, run ID, scenario provenance, detection mode, and safe response metadata in `ransomware_demo_runs`. Historical runs return the persisted evidence; missing runs return HTTP 404.

The current checked model directory contains no ransomware model artifact. The actual detector therefore reports `model_used: rule_based`, and demo runs label the mode `heuristic`. No files are encrypted, binaries executed, hosts isolated, processes terminated, or hashes blocked. Response actions remain simulated/recommended through the existing safe response service.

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

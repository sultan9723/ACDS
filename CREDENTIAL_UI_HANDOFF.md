# Credential stuffing UI handoff

## Current state

The credential-stuffing page now presents a compact investigation workspace. Scenario selection is kept separate from the displayed run, alerts are selected into one evidence/review/report panel, and normal runs show an explicit no-alert state. Detection labels are derived from the health/run payload; rule risk scores are not presented as ML probabilities. Manual and legacy simulation tools remain under Advanced tools.

## Changed files

- `frontend/src/pages/CredentialStuffingModule.jsx` — focused workspace layout and interaction changes.
- `frontend/tests/credential-stuffing-demo.test.cjs` — wiring checks for scenario/result separation, selection, no-alert, feedback, PDF, and errors.

Backend routes, detection rules, thresholds, stored records, and reports were not changed for this task.

## 422 correction

The scenario route requires both `scenario_id` and `scenario_version` in `DemoRunRequest`. The UI had sent only the scenario ID, so FastAPI correctly returned HTTP 422 before the service ran. The UI now sends the selected scenario version, and a route-level test submits that exact payload. Validation remains unchanged. Validation errors now surface their FastAPI field messages when available, while failed requests leave the prior investigation selected.

## Checks performed

From `C:\ACDS\frontend`:

```text
node tests/credential-stuffing-demo.test.cjs
node tests/dashboard-metrics.test.cjs
node tests/phishing-investigation-ui.test.cjs
npm.cmd run build
```

Results: all three frontend test commands passed (credential wiring passed; dashboard 4/4; phishing UI 2/2). The production build passed. Vite reported the existing Browserslist age and bundle-size warnings.

From `C:\ACDS`:

```text
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_credential_stuffing_demo.py backend/tests/test_response_action_status.py backend/tests/security/test_auth_hardening.py -q
```

Result: 15 passed, 4 warnings.

## Verification limits

No browser verification was performed in this task. Docker-backed runtime verification was unavailable in the environment, so visual acceptance at 1366x768 and 1920x1080 remains unverified. Existing authentication and API behavior are covered by the backend tests above.

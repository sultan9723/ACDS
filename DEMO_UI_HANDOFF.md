# Phishing investigation demo UI handoff

## Current state

The Email Phishing page keeps the three versioned scenario choices and one run summary while giving the results queue and selected sample details primary space. The selected view now shows the exact scan's subject, sender, plain-text content, prediction, phishing probability, extracted indicators, rule-derived explanation wording, response outcome with execution mode, analyst review controls, and its matching incident PDF download.

Live polling, refresh restoration, and status retry remain available. Detailed run IDs, event IDs, timestamps, durations, current stage, and event errors are inside the collapsed `View execution details` section. Run errors remain visible above that section. Selected-sample stage status is summarized separately.

## Changed files

- `backend/api/routes/threats.py` — exposes persisted sample ID and index in scan rows for exact event/sample selection.
- `frontend/src/pages/PhishingModule.jsx` — compact live details, selected-sample stage summary, exact scan/report merge, and error-preserving execution-details disclosure.
- `frontend/src/components/Dashboard/IncidentDetails.jsx` — plain-text email content, indicators and explanation labels, response outcome, and PDF download.
- `frontend/src/utils/api.js` — authenticated incident PDF download helper.
- `frontend/tests/phishing-investigation-ui.test.cjs` — focused selection, disclosure, error, indicator, and report assertions.

## Verification

- Backend scenario/live/review regression command:
  `$env:PYTHONPATH='backend'; python -m pytest backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/security/test_auth_hardening.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_response_action_status.py backend/tests/test_phishing_live_workflow.py -q`
  — **26 passed, 0 failed**, 4 existing warnings.
- Existing frontend dashboard tests: `node frontend/tests/dashboard-metrics.test.cjs` — **4 passed, 0 failed**.
- Focused UI tests: `node frontend/tests/phishing-investigation-ui.test.cjs` — **2 passed, 0 failed**.
- Frontend production build: `cd frontend; npm.cmd run build` — passed. Existing bundle-size and stale Browserslist warnings remain.
- Browser verification was not performed.

## Limitations

The selected sample stage summary depends on the persisted sample ID/index returned by the scan endpoint; older records without those fields show an unavailable stage summary while their scan details remain reviewable. No models, thresholds, records, reports, credentials, or volumes were changed.

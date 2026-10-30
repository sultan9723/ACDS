# Phishing demo scenarios handoff

## Current state

The Email Phishing page now exposes three repeatable, versioned scenarios:

- `phishing_examples` v1.0: five curated phishing samples.
- `legitimate_examples` v1.0: three curated legitimate samples.
- `mixed_investigation` v1.0: three phishing and three legitimate samples.

Selections are based on stable dataset record IDs in the existing loader. Every scenario sample uses the real phishing orchestrator and existing persistence, review, and incident-report paths. Each new scan, threat, activity record, and generated report carries the scenario ID/version and unique run ID. Failed samples remain failed and are excluded from safe counts and evaluation. The existing random batch selector and seed behavior remain available.

The page shows the scenario description and curated sample count before execution. After a successful run it merges the new results, selects the first result from that run, and displays completed, failed, flagged, safe, and report counts. Existing phishing probability and response-action wording is retained.

## Changed files

- `backend/services/phishing_dataset.py`
- `backend/services/phishing_test_run_service.py`
- `backend/api/routes/threats.py`
- `backend/services/incident_report_generator.py`
- `frontend/src/utils/api.js`
- `frontend/src/pages/PhishingModule.jsx`
- `backend/tests/test_phishing_demo_scenarios.py`

## Checks

- Scenario and response regression tests: `6 passed`.
- Python compilation for changed backend modules: passed.
- Existing frontend dashboard tests: `4 passed`.
- Frontend production build: passed with existing Vite warnings about bundle size and stale Browserslist data.

## Limitations

Scenario availability follows the currently loaded dataset. If a configured dataset lacks the required number of labeled records, that scenario is shown as unavailable rather than filled with invented samples. Scenario version `1.0` is intentionally fixed; changing selections requires a new version. No models, thresholds, previous scans, credentials, or volumes were changed.

Browser verification was not performed.

## Startup commands

```powershell
docker compose up -d mongo backend
cd frontend
npm.cmd run dev
```

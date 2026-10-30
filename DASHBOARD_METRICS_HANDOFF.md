# Truthful dashboard metrics

Completed locally on 2026-10-29 on the existing `demo/recruiter-verification` branch.

## Behavior and sources

- `/dashboard/model-status` and `/dashboard/model/performance` read the configured `MODEL_INFO_PATH` metadata. Accuracy, precision, recall, F1, ROC AUC, confusion matrix, version, and training date are historical evaluation values. Percentage fields retain their existing percent units; `metric_scope` and `metric_units` now identify their meaning.
- `total_predictions` retains its API name but counts all persisted MongoDB `email_scans` records, without a feed-size limit. It is an operational scan count, not the historical test-set size or process-local service counter. `operational_source` identifies the source.
- Model readiness calls the actual phishing service's `is_model_loaded()`. A missing model or service failure returns `model_loaded: false`; health and scanner readiness become degraded/unavailable even if metadata remains present.
- Missing/malformed metadata, missing fields, invalid metrics, and unavailable database counters yield null metrics with a degraded status. A measured zero remains zero. Historical data can remain available while the inference service is unavailable.
- Only one historical evaluation exists, so `accuracy_history` contains at most that one dated point. No trend or synthetic model event log is generated.
- `/dashboard/stats` labels historical model accuracy and returns unavailable counters when authoritative database totals cannot be obtained, rather than counting a bounded fallback feed as a lifetime total. Unmeasured false-positive rate and response time are null.
- The dashboard uses backend health rather than inferring server/model health from active threats. Historical accuracy is labeled and shows its training date. Missing telemetry displays Unavailable/Telemetry Degraded; real zero counts are not replaced by live-feed lengths.
- Current test-run accuracy is separate from historical accuracy. The test panel evaluates only results with explicit correctness labels and shows Unavailable when none exist.
- Removed mock fallback from dashboard stats, accuracy, confusion matrix, activity chart, threat-type chart, and model-log API helpers. No mock response is substituted on errors, even if the legacy mock toggle is enabled. Model logs no longer infer correct classifications or response actions from a prediction alone.

## Files changed

- `backend/api/routes/dashboard.py`
- `backend/tests/test_dashboard_metrics.py`
- `frontend/src/utils/api.js`
- `frontend/src/context/DashboardContext.jsx`
- `frontend/src/pages/Dashboard.jsx`
- `frontend/src/components/Dashboard/ModelPerformanceMetrics.jsx`
- `frontend/src/components/Dashboard/LiveTestingPanel.jsx`
- `frontend/tests/dashboard-metrics.test.cjs`
- `DASHBOARD_METRICS_HANDOFF.md`

Existing unrelated changes were preserved. Datasets, credentials, Docker volume configuration, and reports were not edited. Only the local backend was restarted to load the route changes; nothing was pushed or deployed.

## Verification

| Check | Result |
| --- | --- |
| Dashboard regression + existing phishing product tests | PASS: 18 tests (10 new, 8 existing) |
| Frontend API and rendered-dashboard regression tests | PASS: 4 tests |
| Frontend production build | PASS |
| Diff whitespace check | PASS |
| Read-only comparison against existing metadata and MongoDB | PASS |
| Public backend health after restart | PASS: healthy |
| Browser interaction | NOT VERIFIED |

Commands from `C:\ACDS`:

```powershell
docker compose exec -T backend python -m pytest tests/test_dashboard_metrics.py tests/phishing_detection/test_phishing_product_workflow.py -q --tb=short
cd C:\ACDS\frontend
node --test tests/dashboard-metrics.test.cjs
npm.cmd run build
```

Read-only route/source verification after restart returned:

- Historical accuracy: `95.89812332439678%` (UI rounds to `95.90%`).
- Trained at: `2025-12-11T09:09:15.631964+00:00`.
- Historical confusion matrix: TP 1419, FP 106, FN 47, TN 2158.
- Persisted scans: 23 at verification time; expected to change as real scans are saved.
- Model loaded: true; metric status and system health: healthy.

The comparison invoked the actual route functions in the container against existing sources; it was not an authenticated browser session. Frontend rendering tests use React server rendering with isolated telemetry fixtures, not browser automation.

## Remaining limitations

- There is only one historical evaluation in metadata. It is not a current production-accuracy measurement or a historical time series.
- Operational lifetime counts require MongoDB. A database outage intentionally yields unavailable totals, even if a partial local feed exists.
- Model metadata provenance follows the existing configured metadata path; there is no artifact checksum in the existing metadata to prove that it corresponds to a particular serialized model file.
- CPU, memory, and disk telemetry remain unavailable rather than fabricated.
- Existing Python deprecation warnings, the Vite bundle-size warning, and stale Browserslist-data warning remain. No browser verification was performed.

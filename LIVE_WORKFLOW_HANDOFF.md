# Live phishing workflow handoff

## Current state

The Email Phishing page now starts demo runs through a bounded single-process background runner and polls authenticated run status while the existing synchronous test-run endpoint remains available for existing clients. The runner allows one active run at a time.

Detection, explainability, response, and report stages emit persisted events at their actual boundaries. Events contain a run ID, sample ID, event ID, sequence, stage, status, UTC timestamp, measured duration when finished, safe summary/error text, and response execution mode where available. Supported statuses are started, completed, failed, and skipped. A stage failure emits failed and cannot emit completion for that attempt.

The page displays the scenario and run ID, current sample/stage, event statuses/durations, and safe summaries. Polling stops on terminal status and cleans up on navigation. The last run ID is retained locally so a page refresh restores its persisted timeline. If the process restarts without a terminal run record, the status is reported as interrupted rather than left running.

## Changed files

- `backend/agents/orchestrator_agent.py`
- `backend/services/phishing_test_run_service.py`
- `backend/services/phishing_repository.py`
- `backend/api/routes/threats.py`
- `frontend/src/utils/api.js`
- `frontend/src/pages/PhishingModule.jsx`
- `backend/tests/test_phishing_live_workflow.py`

## Verification

- Dependency configuration inspected: `requirements.txt` and `pyproject.toml` both declare `passlib[bcrypt]`; `backend/Dockerfile` installs `requirements.txt`.
- Dependency setup command: `python -m pip install -r requirements.txt` (completed successfully; `bcrypt 5.0.0`, `passlib 1.7.4`).
- Test-client compatibility command: `python -m pip install "httpx<0.28"` (the project FastAPI/Starlette test client requires the older API).
- Combined command:
  `$env:PYTHONPATH='backend'; python -m pytest backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/security/test_auth_hardening.py backend/tests/test_dashboard_metrics.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_response_action_status.py backend/tests/test_phishing_live_workflow.py -q`
- Combined result: **43 passed, 0 failed**, with 4 existing warnings.
- Focused live workflow command: `$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_phishing_live_workflow.py -q` — **4 passed, 0 failed**.
- Frontend regression command: `node frontend/tests/dashboard-metrics.test.cjs` — **4 passed, 0 failed**.
- Frontend production build: `npm.cmd run build` — passed; Vite reported the existing bundle-size and stale Browserslist warnings.
- Root cause of the terminal HTTP 500: after the worker completed, `_active_run` was intentionally cleared to `None`; `get_run_status()` then called `.get()` on that value while resolving the requested run. This only occurred after completion, matching the observed post-PDF transition. The fix normalizes absent active/last state to empty mappings before selecting the run.
- The status route now logs the full server-side exception with the run ID and returns a generic retryable message without stack traces or sensitive details. The regression test covers start, polling through running to terminal, completed summary serialization, and reload from persisted terminal activity.
- The affected `PHISH-71F097FF` records were inspected and preserved; no scans, reports, or volumes were deleted.
- Browser verification was not performed.
- Docker verification was not performed; Docker Desktop access was unavailable in this environment.
- Mongo-backed HTTP polling could not be rerun because the local Docker/Mongo service was inaccessible; the persisted local run payload and the FastAPI response serialization path were verified instead.

## Limitations

The runner is process-local and daemon-thread based. It is intentionally limited to one concurrent run and does not provide cross-process failover or distributed queueing. Persisted activity events allow a later process to identify interrupted runs, but a run that was interrupted before its first stage event can only be reported as unknown/interrupted. Existing records are not rewritten.

## Startup commands

```powershell
docker compose up -d mongo backend
cd frontend
npm.cmd run dev
```

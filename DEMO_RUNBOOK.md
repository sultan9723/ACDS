# ACDS phishing recruiter demo runbook

## Start locally

From `C:\ACDS`:

```powershell
docker compose up -d mongo backend
Set-Location frontend
npm.cmd run dev
```

Open `http://127.0.0.1:5173` after the frontend reports ready. The backend is expected at `http://127.0.0.1:8000`.

## Five-minute walkthrough

1. Sign in with the existing administrator account and its securely stored strong password.
2. Open **Email Phishing**.
3. Choose **Mixed investigation**. Confirm the fixed curated demo sample count and description, then start the run.
4. Wait for the terminal status. The summary should show completed, failed, flagged, safe, and reports counts.
5. Select a result row. Confirm the selected subject, sender, plain-text sample content, prediction, phishing probability, supporting indicators, response outcome, analyst review, and matching PDF action.
6. Expand **View execution details** to inspect the run ID, scenario ID, sample ID, stage statuses, event IDs, timestamps, durations, and any safe error summaries.
7. Submit or inspect analyst review, then download the incident PDF from the selected result. The run ID, scan ID, incident ID, report ID, and review should refer to the selected investigation.
8. Refresh the page, restore the selected run, and confirm its persisted timeline and terminal summary remain available.

## What the demo represents

- **ML:** the loaded phishing detector's prediction and positive-class phishing probability.
- **Rule-based:** extracted indicators and evidence used to explain a result; these are not internal model reasoning.
- **Simulated:** response actions whose implementation records a simulation or proposal without external execution.
- **Logged only:** notifications recorded in the system. A log does not mean an email was delivered.
- **Local report:** PDF generation from the selected incident's persisted evidence.

The demo does not enable destructive actions or external integrations.

## Recovery

- If status polling reports an error, keep the displayed run ID and use **Retry status**. A terminal or interrupted run remains reloadable.
- If an interrupted run is shown after a backend restart, start a new scenario; the old run is retained as interrupted/unknown and is not rewritten.
- If a PDF is unavailable, refresh the selected result and verify that its report ID matches the selected incident before retrying the download.
- If login fails, use the existing administrator reset procedure with a password that satisfies the configured complexity rules. Do not weaken authentication.
- If Docker is unavailable, start Docker Desktop and rerun `docker compose up -d mongo backend`; inspect `docker compose ps` before retrying the UI.

## Verification record

| Check | Result | Evidence or limitation |
|---|---|---|
| Auth, product, scenario, response, and live backend tests | **PASS** | 40 passed, 8 warnings, combined pytest command recorded below |
| Frontend focused tests | **PASS** | Dashboard metrics 4 passed; investigation UI 2 passed |
| Frontend production build | **PASS** | `npm.cmd run build`; existing Browserslist and bundle-size warnings only |
| Live endpoint unauthenticated rejection | **PASS** | Status and events endpoints returned HTTP 401 |
| Backend health | **PASS** | `GET /health` returned HTTP 200 |
| Docker-backed authenticated scenario through PDF and reload | **UNVERIFIED** | Docker Engine access was denied in this environment; no Docker claim is made |
| Browser click-through | **UNVERIFIED** | Browser verification was not performed |
| Actual backend restart persistence | **UNVERIFIED** | Isolated persisted reload coverage passed; Docker restart could not be run |
| Isolated interruption handling | **PASS** | Missing terminal record is reported as `interrupted` in the live workflow regression suite |

Combined backend command:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/security/test_auth_hardening.py backend/tests/security/test_demo_admin.py backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/phishing_detection/test_demo_api_acceptance.py backend/tests/test_phishing_demo_scenarios.py backend/tests/test_response_action_status.py backend/tests/test_phishing_live_workflow.py -q
```

Frontend commands:

```powershell
Set-Location frontend
node tests/dashboard-metrics.test.cjs
node tests/phishing-investigation-ui.test.cjs
npm.cmd run build
```

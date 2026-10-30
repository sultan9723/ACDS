# ACDS phishing recruiter demo runbook

## Start locally

From `C:\ACDS`:

```powershell
docker compose up -d mongo backend
Set-Location frontend
npm.cmd run dev
```

Open `http://127.0.0.1:5173` after the frontend reports ready. The backend is expected at `http://127.0.0.1:8000`.

## Five-minute two-module walkthrough

1. Sign in with the existing administrator account and its securely stored strong password.
2. Open **Email Phishing**, choose **Mixed investigation**, confirm the curated sample count, and start the run.
3. Wait for terminal status, select a result, inspect the phishing probability and evidence, review it, download its matching PDF, then refresh and confirm the run timeline restores.
4. Open **Credential Stuffing**. Select **Suspicious activity across multiple accounts**, confirm its versioned event count, and run it. The summary should show the run ID, observed failures, accounts, source IPs, triggered rules, and alert.
5. Select the alert, confirm the evidence and recommendation-only response label, save analyst feedback, and download the matching PDF. Change the scenario selector afterward to confirm the displayed run keeps its original scenario.
6. Select **Normal login activity** and run it. Confirm the explicit no-alert outcome; observed failures remain events and are not relabeled as an attack.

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

## Verification categories

### Automated results

The combined backend regression command below passed **44 tests** with 8 warnings, covering authentication, phishing scenarios, live terminal polling, analyst review, PDF generation/reload, credential scenario payloads, credential feedback/PDF, and response labels. Frontend focused tests passed (credential wiring, phishing UI 2/2, dashboard 4/4), and the production build passed.

### User-reported browser checks

No new browser results were supplied for this checkpoint.

### Unverified local behavior

Browser click-through at desktop sizes and Docker-backed API execution remain unverified in this environment. Docker Engine access was previously denied; no Docker or browser acceptance is claimed.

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

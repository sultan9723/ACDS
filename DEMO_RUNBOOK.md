# ACDS four-module demo runbook

Local demo walkthrough for the authenticated dashboard. Use only inert, synthetic, metadata/telemetry inputs. Never execute a binary or enable quarantine, blocking, termination, deletion, or other real enforcement.

## Start

1. Ensure the backend, MongoDB, and frontend are running through the project’s approved local setup.
2. Open the frontend and sign in with an active administrator account.
3. Keep the browser network panel available to confirm authenticated API calls and PDF responses.

## 1. Phishing

1. Open **Email Phishing** and run the curated test workflow.
2. Confirm samples show the detector’s reported model/method, prediction, evidence, lifecycle stages, and response records.
3. Select an investigation, submit analyst feedback, reload the investigation, and confirm feedback identity persists.
4. Download the matching PDF and verify its report, incident, and run/sample identity.

## 2. Ransomware

1. Open **Ransomware** and choose the normal/inert scenario first.
2. Run the suspicious scenario using only the supplied command, PE metadata, or file-activity description; do not upload or execute a real binary.
3. Confirm the detector mode is the value returned by the API, with heuristic/rule-based wording when the model is unavailable.
4. Confirm evidence, timeline, and response records say simulated/recommended/logged only.
5. Select a previous run and verify persisted evidence and missing-run 404 behavior in the network panel.

## 3. Malware

1. Open **Malware** and run **Ordinary activity (v1)**.
2. Run **Suspicious activity (v1)**; both scenarios use metadata-only inert samples.
3. Confirm each run receives a unique ID, prior runs remain selectable, and the persisted detector/explainability/response/timeline evidence is shown.
4. Confirm the current mode is model-backed only if the API says so; otherwise verify explicit heuristic/rule-based wording.
5. Generate and download the matching PDF. Verify its report/threat identity matches the selected run, then check a fabricated run/report ID returns 404.

## 4. Credential stuffing

1. Open **Credential Stuffing** and run **Normal login activity (v1)**; confirm no suspicious alert is created.
2. Run **Suspicious activity across multiple accounts (v1)**; confirm rule evidence, event window, accounts, source IP, alert, and rule-based mode.
3. Select the alert, submit analyst feedback, reload the alert/run, and confirm feedback and provenance remain associated.
4. Download the matching PDF and verify report, alert, and run IDs.
5. Confirm all response wording says recommendation/log only; no account lockout or IP blocking is performed.

## Finish

Record tested behavior separately from code inspection. If Docker Engine or browser control is unavailable, mark those checks unverified; do not infer a pass from unit tests or handoff claims. Preserve runtime data, reports, secrets, and unrelated worktree changes.

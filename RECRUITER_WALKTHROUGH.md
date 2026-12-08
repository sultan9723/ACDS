# ACDS recruiter walkthrough

As-of: 2026-11-03  
Branch: `demo/recruiter-verification`  
Source checkpoint inspected: `956ebf0`

This is a presentation guide based on the current source, automated tests, and recorded local artifacts. It is not a production-readiness claim. Docker connectivity/rebuild checks and browser click-through remain unresolved.

## 60-second introduction

“ACDS is a security investigation dashboard that brings several detection workflows into one authenticated React/FastAPI application. A user can inspect truthful dashboard telemetry, run curated phishing, credential-stuffing, ransomware, and malware demonstrations, review the evidence produced by each pipeline, record analyst feedback where supported, and generate an investigation PDF. The demos are deliberately inert: they use email samples, login-event telemetry, command descriptions, or file metadata rather than executing malware or enforcing containment. The backend coordinates fixed detection, explanation, response-recording, persistence, and reporting stages. Where an optional model is unavailable, the UI and API identify heuristic or rule-based behavior instead of presenting it as ML.”

## Five-minute walkthrough

Use an authenticated account. The exact live clicks below are the intended flow; browser/Docker execution was not performed in the current verification session, so do not call this a live acceptance result.

### 1. Dashboard — about 45 seconds

Click **Dashboard**.

Explain:

- The headline counters come from authoritative database counters when available. If those counters are unavailable, the API returns unavailable/degraded values rather than inventing totals from a bounded feed.
- Model accuracy, precision, recall, F1, ROC AUC, and the confusion matrix are historical evaluation metadata, not proof of current online performance. The UI labels the historical scope and training date.
- Model readiness comes from the inference service. Metadata being present does not imply that the runtime model is loaded.
- A real zero remains zero; missing telemetry is shown as unavailable/degraded.

Click a recent activity/threat item only if it is populated, and point out that the detail fields retain source IDs, module, severity, evidence, review state, and response records when those records exist.

Implementation support: `frontend/src/pages/Dashboard.jsx`, `frontend/src/context/DashboardContext.jsx`, `frontend/src/components/Dashboard/*`, `backend/api/routes/dashboard.py`, `DASHBOARD_METRICS_HANDOFF.md`, and `backend/tests/test_dashboard_metrics.py`.

### 2. Phishing — about 90 seconds

Click **Email Phishing**. Choose a catalog scenario if the scenario panel is available, then click **Run Test** or **Run scenario**.

Explain:

- The curated run uses selected phishing and legitimate email records. The workflow reports the dataset source, scanned/completed/flagged/safe/failed counts, and—when labels are available—accuracy, precision, recall, F1, and false-positive/false-negative counts.
- Select a result. Explain the displayed probability/confidence, prediction, severity, sender/subject/content, evidence, indicators, risk factors, and lifecycle stages. These are the stored scan/result fields; they are not a fabricated explanation added by the UI.
- Click the analyst review control and submit an appropriate verdict such as true positive, false positive, or needs review. Explain that the authenticated review identity and review fields are persisted and restored after reload.
- Click the matching **PDF** action. Confirm the report/incident/scan identity in the UI or response metadata.

Implementation support: `frontend/src/pages/PhishingModule.jsx`, `frontend/src/components/Phishing/EmailList.jsx`, `frontend/src/components/Dashboard/IncidentDetails.jsx`, `frontend/src/utils/api.js`, `backend/api/routes/threats.py`, the phishing services under `backend/services/`, the phishing detection tests under `backend/tests/phishing_detection/`, and `DEMO_HANDOFF.md`/`LIVE_WORKFLOW_HANDOFF.md`.

Be precise about ML: the phishing workflow can use the configured phishing model and reports its evaluation/runtime state. Do not describe every displayed evidence item as an LLM explanation or claim that a model was live unless the API/model-health response says so.

### 3. Credential stuffing — about 55 seconds

Click **Credential Stuffing**. Choose **Normal login activity (v1)** and run it.

Explain that the normal scenario contains four ordinary events from one account and one source IP, and should create no suspicious alert. Then choose **Suspicious activity across multiple accounts (v1)** and run it.

Point out:

- Twelve failed events target six accounts from one source IP in a five-minute window.
- The investigation shows event count, account count, source IPs, alert count, risk score/confidence, detection source, and the rule-derived evidence.
- The current environment has no optional credential-stuffing model artifact, so the honest mode is fallback rule-based detection. The service can report optional ML availability, but the demo must not be narrated as ML when `model_available` is false.
- Select an alert, submit analyst feedback, reload/select the alert again, and explain that feedback and provenance remain attached to the alert/run.
- Download the matching PDF and point out the report, alert, and run identity.

Implementation support: `frontend/src/pages/CredentialStuffingModule.jsx`, `frontend/src/utils/api.js`, `backend/services/credential_stuffing_service.py`, `backend/api/routes/credential_stuffing.py`, `backend/tests/test_credential_stuffing_demo.py`, and `CREDENTIAL_DEMO_HANDOFF.md`.

### 4. Ransomware — about 45 seconds

Click **Ransomware**. Choose **Ordinary file activity (v1)** first, then **Suspicious encryption-like activity (v1)**.

Explain:

- The ordinary scenario describes backup/document activity; the suspicious scenario describes commands associated with shadow-copy deletion, encoded PowerShell, and cipher activity. These are text descriptions only. No command is executed, no file is encrypted, and no host is isolated.
- The orchestrator sends each description through detection, explainability, and safe response-recording stages. The run displays event/alert counts, persisted evidence, severity, and detection mode.
- The current checked environment has no ransomware model artifact. The API therefore reports `model_used: rule_based` and the demo labels the run `heuristic`.
- Response language means simulated/recommended/logged only. It is not proof that a process was terminated, a hash blocked, or a host isolated.

Implementation support: `frontend/src/pages/RansomwareModule.jsx`, `frontend/src/components/Ransomware/RansomwareList.jsx`, `frontend/src/components/Ransomware/RansomwareThreatDetails.jsx`, `backend/services/ransomware_demo_service.py`, `backend/agents/ransomware_orchestrator_agent.py`, `backend/api/routes/ransomware.py`, `backend/tests/test_ransomware_demo.py`, and `RANSOMWARE_DEMO_HANDOFF.md`.

### 5. Malware — about 45 seconds

Click **Malware**. Select **Ordinary activity (v1)**, click **Run scenario**, then select **Suspicious activity (v1)** and run it.

Explain:

- Both scenarios use synthetic file metadata. The ordinary sample is a document; the suspicious sample is packed executable metadata. No file is downloaded or executed.
- The run receives a unique `MAL-DEMO-...` ID. The selected row exposes detector output, persisted explainability, and response evidence.
- In the current environment the optional malware model is absent, so the actual mode is explicitly `heuristic` with rule-based detector output. If the API returns a model-backed mode in another environment, show that returned value rather than assuming it.
- Select a previous run to demonstrate history reload, generate the matching PDF, and explain that missing run/report IDs return 404 rather than a mock success.

Implementation support: `frontend/src/components/Malware/MalwareList.jsx`, `frontend/src/components/Malware/MalwareThreatDetails.jsx`, `frontend/src/utils/api.js`, `backend/services/malware_demo_service.py`, `backend/agents/malware_orchestrator_agent.py`, `backend/api/routes/malware.py`, `backend/tests/test_malware_demo.py`, and `MALWARE_DEMO_HANDOFF.md`.

## Architecture explanation

```text
React pages/components
        │ shared Axios API helpers + bearer token
        ▼
FastAPI routes + authentication dependencies
        │ validate request, select scenario, expose status/history/report
        ▼
Detection/orchestration pipeline
        │ detector → explainability/evidence → response record → report
        ▼
Mongo collections and local stores
        │ run IDs, scan/alert/review provenance, persisted evidence
        ▼
Report generators + authenticated PDF download
```

Representative support files:

- Frontend: `frontend/src/pages/`, `frontend/src/components/`, and `frontend/src/utils/api.js`.
- API/auth: `backend/main.py`, `backend/api/routes/auth.py`, `backend/api/routes/dashboard.py`, `backend/api/routes/credential_stuffing.py`, `backend/api/routes/ransomware.py`, `backend/api/routes/malware.py`, and the phishing route/service modules.
- Pipeline coordination: the phishing workflow services, `backend/agents/ransomware_orchestrator_agent.py`, and `backend/agents/malware_orchestrator_agent.py`.
- Persistence/reporting: the module services, `backend/database/`, `backend/services/incident_report_generator.py`, local phishing stores, Mongo collections, and `data/demo-reports/`.

The “orchestrator” name means a fixed application pipeline coordinator. These components call known detector, explainability, response, alert, and report stages in sequence. They are not autonomous LLM planning agents and should not be presented as making open-ended plans.

## Vocabulary to use accurately

| Term | Accurate explanation |
|---|---|
| ML/model-backed | A configured model artifact is loaded and the detector reports model-backed inference. Verify the API health/result before claiming this. |
| Heuristic | A deterministic or fallback detector path used when the optional model is absent; malware and ransomware currently use this mode in the checked environment. |
| Rule-derived explanation | Evidence assembled from explicit features/rules, such as repeated failed logins, many accounts, one source IP, or suspicious command indicators. Credential stuffing currently uses this fallback. |
| Logged notification | A persisted record that an alert or response recommendation was recorded. It does not mean an external action occurred. |
| Simulated action | A safe response representation with fields such as `execution_mode: simulated`; it is intentionally non-enforcing. |
| Recommendation | A suggested action such as quarantine, blocking, termination, or host isolation. In these demos it remains a recommendation only. |
| Historical metric | Evaluation metadata from a prior labeled evaluation, not an online accuracy guarantee. |

## Ten likely technical interview questions

1. **How do you evaluate the phishing detector?**  
   Use labeled evaluation records and report accuracy, precision, recall, F1, ROC AUC, and the confusion matrix. Explain the difference between historical evaluation metadata and current model readiness; do not infer live quality from the dashboard alone.

2. **How do you handle false positives?**  
   The phishing and credential workflows expose analyst review/feedback, including true-positive, false-positive, and needs-review outcomes where supported. The dashboard preserves an unavailable value when a false-positive rate is not measured rather than inventing one. Feedback is stored for future improvement; retraining is not automatic.

3. **Is every detection ML?**  
   No. Phishing may use its configured model. Credential stuffing currently uses fallback rules when its optional artifact is unavailable. Ransomware and malware currently report heuristic/rule-based behavior because their optional model artifacts are absent. The API’s mode and health fields are the authority.

4. **How is authentication enforced?**  
   FastAPI routes use `get_current_user` dependencies and the frontend’s shared Axios setup sends the bearer token. Tests cover unauthenticated rejection for protected demo routes and authenticated access. This walkthrough does not claim a fresh Docker login test.

5. **What is persisted?**  
   Scenario/version, unique run IDs, samples/events, detector output, evidence/explainability, response metadata, analyst identity, review/feedback fields where applicable, and report metadata are persisted through module-specific stores/collections. The malware service explicitly removes internal Mongo `_id` fields from API responses and serializes nested BSON IDs safely.

6. **What happens when storage or inference fails?**  
   APIs and UI expose degraded/unavailable states or specific errors. The dashboard does not turn a bounded fallback feed into lifetime totals. Malware scenario and history loading are independent so a history error does not disable the scenario catalog. Missing investigations/reports return 404; the safe malware path does not claim success with a placeholder record.

7. **How is the PDF tied to the investigation?**  
   The selected run/scan/alert carries its report identity. The report endpoint generates or resolves the report for that identity, and the authenticated download endpoint serves the matching file. Tests cover matching identity and missing-report 404 behavior for the malware demo, with analogous coverage in other module handoffs.

8. **How do you test this system?**  
   Backend pytest covers module scenarios, persistence, auth, missing-model behavior, feedback, reports, and regressions. Frontend `.cjs` checks cover phishing, credential stuffing, dashboard metrics, and malware UI wiring; ESLint and Vite production build also run. The latest documented cross-module backend run passed 116 tests with 8 warnings. Docker and browser tests remain gaps.

9. **What are the main false-confidence risks in a demo?**  
   A generated PDF or persisted record proves the application path ran, not that a real enforcement action occurred. Historical accuracy is not current performance. A rule-derived explanation is not an ML explanation. Optional models may be absent. State these boundaries and show the returned mode/source fields.

10. **How would this scale?**  
   The current implementation is a local/demo-oriented baseline: synchronous fixed pipelines, bounded list reads, local PDF artifacts, module-specific persistence, and optional model loading. Production scaling would require explicit queue/worker boundaries, idempotency, pagination and retention, centralized report storage, model/version governance, observability, rate limits, stronger multi-tenant authorization, and load/failure testing. Those improvements are not claimed to exist here.

## Fallback presentation: recorded evidence only

If a live environment is unavailable:

1. Use the source-backed narrative above and show selected code snippets or the existing handoff tables for scenario definitions, modes, persistence, and response safety.
2. Use PDFs already present under `data/demo-reports/` as recorded artifacts. Open one only to demonstrate the report format and explain that it is an existing local artifact; do not imply that it was generated during the meeting or that it proves a live browser/Docker run.
3. No screenshot files were located in the repository scan used for this guide. If existing screenshots are supplied separately, label each as **recorded screenshot — not a live run**, include its capture date/context, and avoid presenting it as current runtime evidence.
4. Show automated evidence from the handoffs: backend regression results, frontend checks, lint, and production build. These validate code paths, not browser rendering or container deployment.

## Remaining document requirements and verification gaps

- Docker Engine connectivity, image rebuild, authenticated container workflow, and backend-restart retrieval remain unresolved. Do not claim Docker verification.
- Browser-control click-through, responsive layout, keyboard interaction, and visual PDF review remain unverified. Do not claim a browser pass.
- Model-backed ransomware, malware, and credential-stuffing behavior remains unavailable/unverified in the checked environment; present the current demos as heuristic/rule-based where the API says so.
- `pip check` has unrelated global-environment conflicts documented in `FINAL_DEMO_ACCEPTANCE.md`; do not omit that qualification when discussing environment health.
- Existing non-demo legacy handlers may retain broader fallback behavior; the safe curated demo paths are the appropriate walkthrough scope.
- No production-readiness conclusion is supported by this guide.

# Credential-stuffing demo handoff

## Current state

The credential-stuffing page now has two fixed versioned scenarios:

- **Normal login activity (v1):** four ordinary events from one account and one IP; no suspicious rule is triggered.
- **Suspicious activity across multiple accounts (v1):** twelve failed events from one IP across six accounts; the rule engine produces alerts and evidence.

Scenario runs receive unique `CRED-RUN-...` IDs. Event, alert, feedback, report metadata, scenario ID/version, and analyst identity are persisted through the existing credential-stuffing service. The page shows the analyzed time window, event/account/source-IP counts, triggered rules, supporting evidence, rule-based detection mode, and recommendation-only response wording. Alert selection restores its run and feedback identity. PDF downloads use the authenticated Axios token interceptor and expose matching report, alert, and run headers.

The optional credential-stuffing model remains unavailable in this environment. The demo labels detection as fallback rule-based and does not claim ML output.

## Changed files

- `backend/api/routes/credential_stuffing.py`: route-level authentication, authenticated analyst identity, scenario preview/run/reload endpoints, authenticated PDF response identity headers.
- `backend/services/credential_stuffing_service.py`: fixed scenario definitions, run provenance, persisted demo runs, rule summaries, report metadata, and alert/run identity.
- `backend/tests/test_credential_stuffing_demo.py`: normal/suspicious rule behavior, authentication, feedback, PDF metadata, and reload coverage.
- `frontend/src/utils/api.js`: authenticated scenario/run/reload calls and blob PDF download.
- `frontend/src/pages/CredentialStuffingModule.jsx`: scenario preview/run, investigation summary, alert selection, feedback recovery, and matching PDF display.
- `frontend/tests/credential-stuffing-demo.test.cjs`: focused UI/API wiring checks.
- `CREDENTIAL_DEMO_HANDOFF.md`: this handoff.

Ransomware and malware routers were not modified.

## Exact checks

From `C:\ACDS`:

```powershell
$env:PYTHONPATH='backend'; python -m pytest backend/tests/test_credential_stuffing_demo.py backend/tests/test_response_action_status.py backend/tests/security/test_auth_hardening.py -q
```

Result: **15 passed, 4 warnings**.

From `C:\ACDS\frontend`:

```powershell
node tests/credential-stuffing-demo.test.cjs
npm.cmd run build
```

Results: focused UI wiring **passed**; production build **passed**. Existing Vite warnings remain for stale Browserslist data and a large bundle.

Preservation checks also passed: 

- `node tests/dashboard-metrics.test.cjs` → **4 passed**.
- `node tests/phishing-investigation-ui.test.cjs` → **2 passed**.

The authenticated route tests prove unauthenticated requests return 401 and authenticated scenario preview works. Service tests use an isolated fake persistence layer and verify:

- normal scenario creates no alert and no triggered suspicious rule;
- suspicious scenario creates expected rule evidence;
- event and alert records carry the same run/scenario provenance;
- feedback survives run reload;
- generated PDF metadata carries the same alert and run IDs.

A read-only request to the already-running backend returned HTTP 200 for the old credential health route. That process was not restarted, so it does not verify the newly authenticated route behavior.

## Three-minute walkthrough

1. Start the existing backend/frontend environment and sign in as an administrator.
2. Open **Credential Stuffing**.
3. In **Curated investigation scenarios**, choose **Normal login activity v1**. Confirm the description and four-event preview, then run it; verify no suspicious alert is created.
4. Choose **Suspicious activity across multiple accounts v1**. Confirm the twelve-event preview and run it.
5. Review the rule-based label, five-minute window, twelve observed events, six accounts, source IP, triggered rules, supporting evidence, and recommendation-only response.
6. Select the resulting alert. Submit **true positive** feedback and confirm the authenticated analyst is recorded.
7. Download **matching PDF** and verify the displayed report, alert, and run IDs match.
8. Refresh alerts or reload the page, select the same alert/run, and confirm feedback and provenance remain present.

## Limitations

- The optional model artifact is missing; the demo is rule-based fallback only.
- Response actions are recommendations/log records. No IP block, account disablement, delivery, or external execution occurs.
- PDF files are generated locally on demand; report metadata is persisted, but the PDF itself remains a local filesystem artifact.
- Docker Engine access was denied in this environment, so Docker-backed scenario, restart, and persistence checks are unverified.
- Browser verification was not performed.
- Existing phishing Docker/browser acceptance remains unverified.


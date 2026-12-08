# SOC phishing investigation slice handoff

Date: 2026-11-03  
Branch: `demo/recruiter-verification`  
Base inspected: `956ebf0 chore: close local demo acceptance`

## Architecture decision

The canonical runtime path is the existing `backend/agents/orchestrator_agent.py:OrchestratorAgent.process_email` pipeline, using its existing `DetectionAgent` and `ExplainabilityAgent`. The new investigation flow calls that same pipeline with `include_response=False`, so detection and evidence execute normally while response remains deferred until an analyst decision and explicit approval.

The older `backend/src/services/phishing_detection` stack remains in the repository for compatibility, but it is not used by this slice. No third detector, agent, or orchestration framework was added.

The existing legacy `POST /api/v1/threats/scan` path is now authenticated and retains its response shape. Legacy phishing review, scan/history, incident list/detail/state, and threat detail endpoints also require the existing bearer-token dependency. The new case endpoints derive actor identity from `get_current_user`; client-supplied analyst names are not trusted for the new workflow.

## Schema and API changes

Implemented in `backend/services/phishing_investigation_service.py`:

- Versioned event schema `schema_version: "1.0"` with stable `event_id`, separate `event_time` and `ingested_at`, `source`, `provenance`, bounded email fields, and full content stored only in the event record.
- Case schema with `case_id`, `correlation_id`, owner, status, timestamps, detection, evidence, `report_id`, analyst notes, decision history, response state, and audit events.
- Detector output records `is_phishing`, confidence, risk score, severity, explicit `mode` (`ml_model` or `heuristic`), detector version, and status. Failed detection uses `status: detection_failed` and never writes `is_phishing: false`.
- State transitions are enforced in `CASE_TRANSITIONS`. Analyst classification is separate from response approval.
- Response state is `proposed → approved/rejected → simulated_completed`; execution is explicitly `execution_mode: simulated` and `real_enforcement: false`. Duplicate execution returns a conflict and cannot create another execution record.
- Audit events record event type, case/event/correlation IDs, actor identity, UTC timestamp, outcome, and non-sensitive details. Tokens, credentials, and full email content are excluded. This is application audit logging, not tamper-proof auditing.

New authenticated endpoints under `/api/v1/threats`:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/investigations` | Submit normalized email event, run detection/evidence, persist or return the idempotent case. |
| GET | `/investigations/{case_id}` | Reload persisted case, evidence, decisions, response, and audit history. |
| POST | `/investigations/{case_id}/decision` | Analyst classification: `true_positive`, `false_positive`, or `needs_review`. |
| POST | `/investigations/{case_id}/response/approval` | Analyst/admin approval or rejection of the simulated response proposal. |
| POST | `/investigations/{case_id}/response/execute` | Record one approved simulated completion. No host action occurs. |

`backend/database/migrations/versions/v012_phishing_investigation_indexes.py` adds unique case/event indexes and audit lookup indexes for Mongo. Local JSON fallback is retained for degraded development mode; live Mongo migration and restart durability were not verified.

Frontend additions extend the existing phishing page with `frontend/src/components/Phishing/PhishingInvestigationPanel.jsx` and API helpers in `frontend/src/utils/api.js`. The panel submits source/sender/subject/content, keeps an event ID across retries, shows actual mode/evidence/failure, retains the case on recoverable reload errors, and exposes decision → approval → simulated execution controls.

## Compatibility and migration considerations

- Existing `/api/v1/threats/scan` response fields and legacy test-run routes remain available. The legacy scan still uses its original response stage; the new investigation endpoint is the approval-gated path.
- Existing demo/test-run tests were updated only where newly protected legacy review routes require an authenticated dependency override; no runtime data was removed.
- Existing scan/threat/report collections are not rewritten. New cases use `phishing_investigations` and `phishing_investigation_audit`.
- `report_id` is retained on a case when an upstream result supplies one. The new submission path does not invent a PDF or silently claim that a report exists.
- Mongo uniqueness is defined by migration and also attempted when the service first accesses the collection. The in-process lock protects local concurrent requests; a live Mongo duplicate-key/retry test remains outstanding.
- No real quarantine, sender blocking, deletion, process termination, external delivery, or other enforcement was added or enabled.

## Verification commands and results

All commands below were run locally in `C:\ACDS`. No Docker command, browser automation, deployment, or restart was performed.

Passed:

```text
python -m py_compile backend/services/phishing_investigation_service.py backend/api/routes/threats.py backend/agents/orchestrator_agent.py backend/database/migrations/versions/v012_phishing_investigation_indexes.py
=> passed

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py backend/tests/phishing_detection
=> 30 passed, 10 warnings in 16.30s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_credential_stuffing_demo.py backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py
=> 15 passed, 2 warnings in 11.73s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_dashboard_metrics.py backend/tests/security backend/tests/test_response_action_status.py
=> 27 passed, 4 warnings in 13.08s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_demo_scenarios.py
=> 2 passed in 0.58s

Get-ChildItem tests -Filter '*.cjs' | ForEach-Object { node $_.FullName }
=> credential wiring passed; dashboard 4 passed; malware wiring passed; phishing 2 passed; ransomware wiring passed

npm.cmd run lint
=> passed with zero ESLint errors/warnings

npm.cmd run build
=> production build passed; Vite reported the existing stale Browserslist data and large-chunk warning
```

The focused slice includes:

- unauthenticated rejection of investigation submission and `/threats/scan`;
- exact email JSON payload accepted by FastAPI;
- actual local phishing model execution and evidence extraction;
- duplicate submission returning the original case ID;
- persisted local reload of detection mode, event ID, audit events, and response history;
- failed detector state remaining visibly failed rather than safe;
- invalid analyst transitions, missing-case 404, user-role approval rejection;
- repeated response execution conflict;
- nested BSON `ObjectId` serialization without `default=str`.

Inconclusive/limited:

```text
$env:PYTHONPATH='backend'; pytest -q backend/tests
=> progressed to roughly 51%, then stopped producing output; interrupted after the existing long-running area.

$env:PYTHONPATH='backend'; pytest -q backend/tests --ignore=backend/tests/phishing_detection/integration --ignore=backend/tests/ransomware_detection/integration --ignore=backend/tests/test_phishing_live_workflow.py
=> progressed to roughly 58%, then stopped producing output; interrupted.

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_api_endpoints.py
=> stalled without a result; interrupted.

npm.cmd test
=> no `test` script is declared in frontend/package.json; the existing CJS checks were run directly as listed above.
```

The actual-model test emitted scikit-learn artifact-version warnings (artifact trained under 1.7.2, runtime 1.9.1); it passed, but this is a model compatibility limitation rather than a clean production-model verification.

## Remaining limitations

- Docker/Mongo connectivity, migration execution against live Mongo, cross-process duplicate races, and restart recovery were not verified.
- Browser click-through was not performed.
- Local JSON fallback is useful for development but is not a customer durability or backup guarantee.
- The application still has parallel legacy phishing services and legacy response-shaped routes; the new slice is the canonical approved-response path, but broader consolidation remains.
- There is no tenant model; this slice is deliberately single-organization only.
- Audit records are not cryptographically tamper-proof and have no central export/retention policy.
- New case submission preserves report association but does not generate a report automatically.
- No production readiness, customer deployment readiness, or real enforcement capability is claimed.

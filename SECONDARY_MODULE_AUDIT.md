# Secondary module audit

This is a source and safe-runtime assessment of ransomware, malware, and credential stuffing. It does not change code, models, thresholds, credentials, volumes, or records. No malware was executed and no host, network, or file-encryption action was enabled.

## Comparison

| Module | What can be submitted/run | Detection and evidence | Response | Persistence, report, and review | Authentication | Runtime status |
|---|---|---|---|---|---|---|
| Ransomware | `RansomwareModule.jsx` exposes command scans, three-layer command/PE/file-activity scans, executable upload, and history. Routes also expose batch, quick, explain, `detect-layers`, and `monitor-encryption` (`frontend/src/components/Ransomware/ThreeLayerDetectionScanner.jsx`; `backend/api/routes/ransomware.py:274,359,414,438,877,1067,1206`). | The orchestrator calls detection and explainability agents (`backend/agents/ransomware_orchestrator_agent.py`); layers combine command classification, PE analysis, and mass-encryption rules. The legacy ML service has a rule fallback (`backend/ml/ransomware_service.py:99-188,229-269`). The live health endpoint reported `model_loaded:false`, so model-backed behavior is not currently verified; command/file indicators are real processing when a request succeeds. | Recommendations and response records use the safe response orchestration service. The UI explicitly says “Safe simulated SOC workflow” (`frontend/src/components/Ransomware/ResponseActionsPanel.jsx:15-161`). It records actions and timelines; it does not execute host isolation, process termination, or hash blocking. | Scans may be saved to `ransomware_scans` and detected threats to `threats` (`backend/api/routes/ransomware.py:180-238,326`). Response history is persisted. Ransomware reports are generated/stored and downloadable (`backend/api/routes/ransomware.py:705-767`; `backend/services/ransomware_incident_report_service.py`). There is no analyst-review endpoint. Historical scan rows contain summaries but not `raw_result`; selecting them can leave the details panel without the original pipeline evidence (`frontend/src/components/Ransomware/RansomwareList.jsx:31-74,211-220`). List/threat detail routes have mock fallbacks (`backend/api/routes/ransomware.py:508-528,570-586,1038-1063`). | Router is included without `Depends(get_current_user)` (`backend/main.py:57`). The module's scan, response, report, and history routes therefore lack route-level authentication. | `GET /ransomware/health` returned HTTP 200 with `status:"degraded"`, `model_loaded:false`, `orchestrator_ready:true`. `GET /ransomware/model/info` also reported no loaded model. Docker/browser E2E was not run. |
| Malware | `MalwareList.jsx` accepts filename, hash, size, and type; it can run one scan, a batch, quick/behavioral API paths, and start/stop or manually run the demo scheduler (`frontend/src/components/Malware/MalwareList.jsx`; `backend/api/routes/malware.py:168-305`; `backend/api/routes/malware_demo.py`). | `/scan` calls `MalwareOrchestratorAgent.process_sample`, which runs detection, explainability, response, and a structured report (`backend/agents/malware_orchestrator_agent.py:80-135`). The ML service loads pre-trained artifacts when present and otherwise uses rule-based fallback (`backend/ml/malware_service.py:67-269`). A safe synthetic direct check found no binary model artifact and returned `model_loaded:false`, `model_used:"rule_based"`; this did not persist data. Scheduler data is Hugging Face when available and otherwise explicitly synthetic (`backend/services/malware_demo_scheduler.py:5,133-185`). Evidence is metadata/behavior features, not file execution. | Malware response agents return action records with simulated/logged modes; the existing response-status test covers those labels. No destructive action was run. | `/scan` and behavioral scans save to `malware_scans`; positive detections may also save `threats` (`backend/api/routes/malware.py:76-166,188-242`). The orchestrator report is returned in-memory and is not a report collection/PDF endpoint. Historical list rows are real when Mongo is available, but route fallbacks return `data_source:"mock"` (`backend/api/routes/malware.py:310-398`). The UI reconstructs a placeholder explainability object for historical rows (`frontend/src/components/Malware/MalwareList.jsx:235-269`), with no analyst review or report download. | Router is included without authentication (`backend/main.py:58`). | `GET /malware/scans/list?limit=1` returned HTTP 200 with an empty database-backed list. Direct local model check reported no binary artifact and rule-based output. No persisted scan was created for this audit. |
| Credential stuffing | `CredentialStuffingModule.jsx` supports one manual login event, a fixed synthetic batch, a synthetic attack simulation, alert refresh, feedback, and report opening. API paths are `/login-event`, `/analyze`, `/simulate-attack`, `/alerts`, `/feedback`, `/retraining-data`, and `/report/{alert_id}` (`backend/api/routes/credential_stuffing.py:49-150`). | `CredentialStuffingService` persists each normalized login event, computes windowed IP/username features and rule evidence, and optionally adds model output (`backend/services/credential_stuffing_service.py:97-178,383-548`). Runtime health reported `model_available:false` and `model_load_error:"model file not found"`, so the current path is explicitly fallback rule-based. Evidence is derived from actual submitted or synthetic events. | `_store_response_action` records a `recommended` action and says it records recommendations only (`backend/services/credential_stuffing_service.py:586-596`). No external delivery, lockout, or block is performed. | Alerts, login events, response recommendations, analyst feedback, and retraining records are stored in Mongo collections (`backend/services/credential_stuffing_service.py:29-34,195-245`). Feedback is supported in the UI. A PDF is generated from the alert and feedback on demand (`:263-284`), but no report metadata or stable report ID is persisted. | Router is included without authentication (`backend/main.py:65`). Report and feedback endpoints are also unauthenticated. | `GET /credential-stuffing/health` returned HTTP 200: database and collections available, module healthy, model unavailable. No synthetic event was submitted during this audit to avoid changing runtime records. |

## Implemented versus verified

Implemented source paths exist for all three modules. Ransomware has the broadest surface, including layered detection, safe response recording, and PDF generation. Malware has a structured in-memory pipeline plus scan persistence, but no connected review/report workflow. Credential stuffing has the most complete persisted alert → analyst feedback → PDF path and makes model unavailability explicit.

Runtime verification was limited to read-only health/model/list requests and direct, non-persisting synthetic model checks. The backend was reachable at `127.0.0.1:8000`. Docker Engine access was denied, so no Docker restart or authenticated end-to-end run was claimed. Browser verification was not performed. The existing phishing Docker/browser acceptance remains unverified.

## Concrete blockers

### Ransomware

- The running service reports no loaded ransomware model; the meaningful demo is therefore degraded to heuristics/layers until the configured artifact is available.
- Historical scan selection can lose the original pipeline result because list rows do not carry `raw_result`; details then cannot reliably match evidence to the selected scan.
- Mock fallbacks can present invented history when the database is unavailable.
- Response is safe simulation/recording only, and no analyst-review path exists.
- All routes lack authentication.

### Malware

- No binary model artifact was available in the checked environment; file-metadata detection uses rule-based behavior.
- Historical details substitute placeholder explainability and have no report/review access.
- The structured report is returned by the orchestrator but is not persisted or downloadable.
- Demo scheduler may use synthetic fallback samples, and list/detail routes can return mock records.
- All routes lack authentication.

### Credential stuffing

- The optional model artifact is missing, so the current demo is rule-based only.
- PDF generation is on demand from an alert, without persisted report metadata or a stable report record.
- There is no response execution evidence beyond a recommended action record.
- All routes, including feedback and report download, lack authentication.

## Existing tests and safe checks

- Ransomware unit and mocked integration workflow: `python -m pytest backend/tests/ransomware_detection/unit/test_ransomware_detection_module.py backend/tests/ransomware_detection/integration/test_ransomware_workflow.py -q` → **52 passed**.
- Ransomware integration smoke plus response-action status coverage: `python -m pytest backend/tests/test_response_action_status.py backend/tests/test_ransomware_integration.py -q` → **7 passed, 1 warning** (one legacy test returns a dict instead of asserting).
- Existing response-action tests verify malware action labels, but there are no malware route/orchestrator integration tests.
- No credential-stuffing service or route tests were found.
- Safe direct checks used synthetic, inert metadata/command strings only. Ransomware direct check reported no model and fallback output; malware direct check reported no model and `rule_based` output.
- Read-only live checks: ransomware health/model info, malware scan list, and credential-stuffing health all returned HTTP 200. The credential health response reported database/collections available and model unavailable.
- Frontend production build: `cd frontend; npm.cmd run build` → **passed**, with existing Browserslist and bundle-size warnings.

## Recommended next module

Credential stuffing is the smallest reliable path to a meaningful recruiter demo. It already has a user-submittable synthetic path, persisted evidence, analyst feedback, a persisted recommended response record, and PDF generation. Its missing ML artifact is reported honestly, so the demo can be presented as rule-based without inventing model behavior.

## Bounded implementation task and acceptance criteria

Implement one authenticated credential-stuffing demo path using the existing service and UI. Add route-level administrator authentication, a fixed versioned synthetic investigation selection that reuses `/analyze` or `/simulate-attack`, and stable alert/report identity in the UI. Do not add a model, external integration, destructive response, or new infrastructure.

Acceptance criteria:

1. Unauthenticated health, analyze/simulate, alerts, feedback, and report requests are rejected; an authenticated administrator can use them.
2. Repeating the fixed demo produces the same synthetic inputs and unique alert IDs while preserving prior alerts.
3. Every displayed evidence item comes from the persisted login-event window and rule features; model fields say unavailable when the artifact is absent.
4. Response text says recommended/logged only and never claims delivery, blocking, or account enforcement.
5. Selecting the new alert keeps the same alert ID through feedback and PDF generation; report metadata is retrievable after reload.
6. Tests cover authentication, deterministic inputs, persisted alert/evidence identity, feedback, PDF generation, and unavailable-model wording. Frontend production build passes.

No implementation was made in this audit.


# ACDS code-based demo acceptance audit

Reviewed 29 October 2026. No README files were read.

## Branch verdict

- Remote main: `558bb4032aa946c4299a95d230c44a50c9bf764a`.
- Remote develop: `27379db8e8866300a4bd6ab75180e0ef875ab160`.
- Both resolve to tree `4a1c1cf454e52aa5e4363639c133608e27805549`.
- Main is the merge containing develop. There is no tracked content difference to merge.
- Changes in this review are on `demo/verified-workflow`, based on main.
- The user's Windows `demo/working-baseline`, administrator recovery script, and Docker/PDF mount fixes are not in these remote snapshots. Their reported 17 tests are not counted as verification performed here.

## Evidence standard

The supplied ACDS project document supplies FR-1 through FR-15. Its written test results are claims, not fresh runtime evidence. Code presence is not acceptance. A passing test using substitutes is not proof of model inference, Mongo persistence, browser behavior, or external enforcement.

This environment supports Python and a frontend build, but has no Docker executable. Mongo/container restart and Windows browser behavior are NOT VERIFIED. The real-model acceptance test uses temporary local file storage and FastAPI TestClient without application startup; it is not deployment E2E.

## Document acceptance matrix

| Requirement | Current implementation and evidence | Verdict / missing acceptance |
|---|---|---|
| FR-1 Admin authentication | `backend/api/routes/auth.py` has login, bcrypt, lockout, logout revocation, password controls, admin dependencies. Auth regression tests pass using isolated in-memory state. | PARTIAL. Operational routes are not uniformly protected. Unauthenticated dashboard stats returns 401 while incident report listing returns 200. Actual Windows login and Mongo-backed auth restart remain pending. |
| FR-2 Continuous ingestion | `services/phishing_dataset.py`, demo schedulers, credential event submission, and ransomware activity submission exist. | PARTIAL. Dataset replay and submitted events do not establish continuous email-server, filesystem, or network-source connectors. |
| FR-3 Normalization | Dataset row/label normalization and phishing/malware/ransomware preprocessing modules exist. | PARTIAL. Phishing input is exercised by real API acceptance; comprehensive malformed-input/source coverage across all modules is not verified. |
| FR-4 Phishing detection | Tracked TF-IDF/logistic-regression artifact, detection agent, test-run API, scans, evidence, review. | IMPLEMENTED for the exercised email path. Five samples traverse the real model in API acceptance. This small run does not establish general accuracy or every URL-scanning path. |
| FR-5 Ransomware monitoring | Scan endpoints, layered analysis, encryption activity analysis, response orchestration. | PARTIAL. Monitoring accepts supplied activity; continuous host collection is not established. Model-info probe returns model_loaded=false. |
| FR-6 Credential stuffing | Login-event ingestion, rule-based analysis, alerts, simulation, review/export. | PARTIAL. Health probe reports optional model absent and degraded state. Actual identity-provider traffic collection and enforcement are not established. |
| FR-7 Malware detection | File/metadata analysis, behavioral processing, scan endpoints and UI. | PARTIAL. Missing tracked model artifacts and heuristic paths limit the trained-model claim. Routes can return mock records when real records are absent. |
| FR-8 SOAR integration | Local sender/file controls plus response policy classes. Ransomware actions explicitly simulate; malware response flags can be set without external execution. | NOT ACCEPTED as integrated SOAR. No demonstrated Wazuh/Shuffle execution, firewall block, or external account suspension. Phishing adapter passes sender=None and file_path=None. |
| FR-9 Real-time notification | Dashboard activity/alert data and notification logging. | PARTIAL. Delivered email and end-to-end notification latency are not verified. Logging a notification is not proof of delivery. |
| FR-10 Dashboard visualization | React dashboard, phishing Run Test, results queue, investigation/review components. | PARTIAL. Production build passes; browser interaction remains unverified. Recorded workflow summary added in this patch. |
| FR-11 Health monitoring | `/health` and dashboard health routes exist. | PARTIAL. Dashboard health contains hardcoded healthy/loaded values and null CPU/memory/disk metrics. Model-status route contains hardcoded accuracy, prediction count, and relative training date. |
| FR-12 LLM reports | PDF generation, metadata, download and template-based summaries. | PARTIAL. Real PDF response passes acceptance. Generative LLM reporting required by the document is not implemented in the inspected reporting path. |
| FR-13 Analyst feedback | Phishing review service persists verdicts and updates associated records. | IMPLEMENTED for exercised API/local-store path. Review survives storage-object reload. Browser and Mongo restart acceptance remain pending. |
| FR-14 Periodic retraining | Feedback export, retraining recommendation threshold, standalone credential training script. | NOT ACCEPTED as periodic learning. No verified feedback-to-training-to-evaluation-to-model-promotion workflow. |
| FR-15 Complete audit trail | Activity logs, auth audit events, lifecycle summaries and agent incident files. | PARTIAL. Missing/error stages could appear successful; this patch fixes selected failure paths. Logs are written after processing and do not establish precise per-stage execution timestamps or a complete durable audit. |

## Important defects and trust gaps

1. Missing/failed phishing detection could be treated as safe. The orchestrator defaulted toward false, the batch service did not reject returned errors, and the frontend mapped all results into safe/phishing rows. Fixed for the covered cases in this patch.
2. Lifecycle reconstruction marked detection complete even for an error result. Narrative action messages could count as completed responses. Fixed for the covered cases.
3. Response execution is not equivalent across modules. Malware flags and ransomware simulations must be labeled. Phishing response adapter lacks sender/file inputs. Still open.
4. `dashboard.py` model-status returns hardcoded metrics (including 97.2% accuracy and 45,892 predictions). These are not current measured performance. Still open.
5. Operational routes lack uniform auth. Public deployment is not accepted. Still open.
6. The legacy incident JSON store is updated before final processing time/actions are assigned, and storage exceptions are swallowed. Mongo and JSON paths can diverge. Still open.
7. Some frontend helpers and malware routes fall back to mock data. Phishing detail requests already disable the frontend mock fallback, so this is not universal. Still open elsewhere.
8. `/api/v1/malware/health` is not a health endpoint: the dynamic `/{threat_id}` route treats `health` as an ID and returns a mock threat. A 200 response alone does not establish health.
9. Report failures/persistence failures are not comprehensively propagated. The fixes here do not certify every failure path.
10. Health readiness does not prove live agents, loaded models across every module, delivered notifications, or completed external actions.

## Changes delivered in this patch

- Reject absent, malformed, and explicitly failed detection results in the phishing orchestrator.
- Mark orchestrator errors with failed lifecycle state; reject returned pipeline/stage errors in the batch service.
- Keep failed samples out of safe/phishing frontend rows and display the failure count.
- Do not use narrative orchestration messages as evidence of executed actions.
- Render recorded lifecycle stages in Incident Details; retain lifecycle information for scan-only fallback details.
- Display ML/heuristic/unknown method from actual detection output when available.
- Remove the unconditional claim that a SOC ticket exists; replace an empty action list's misleading “not required” message.
- Add failure regressions and real-model/PDF/local-storage API acceptance.

The workflow UI is a recorded summary. Live event streaming, real stage durations, external enforcement, and generative reporting are not added here.

## Verification performed

- Final selected authentication/product/failure/real-model suite: **24 passed**, with two deprecation warnings.
- Real-model API acceptance: passed. Five samples, model_used=true, a generated PDF downloaded through the API, analyst review saved, review and PDF present after re-creating local storage objects.
- Frontend production build: passed; bundle-size warning remains.
- Read-only route probes: dashboard stats unauthenticated=401; incident reports unauthenticated=200; ransomware model_loaded=false; credential optional model absent; malware unknown-ID fallback demonstrated.
- A broader phishing test collection initially stopped because the isolated environment lacked `datasets`. It is NOT counted as a passing full suite. Initial dependency setup also required PyJWT before test collection succeeded.
- Tests run under Python 3.12 in an isolated verification environment, not the Docker image. No browser, Mongo, or container restart pass is claimed.

Selected test command (run with the backend on PYTHONPATH and an isolated test JWT secret configured):

```text
python -m pytest backend/tests/phishing_detection/test_failure_semantics.py backend/tests/phishing_detection/test_phishing_product_workflow.py backend/tests/phishing_detection/test_demo_api_acceptance.py backend/tests/security/test_auth_hardening.py -q
```

Frontend verification used a clean temporary copy with `npm ci --ignore-scripts --no-audit --no-fund` and `npm run build`, avoiding changes to the repository's tracked node_modules. The unrelated pre-existing dataset-cache modification was left untouched and is excluded from the patch.

## Release acceptance gates

Recovery evidence update: the existing isolated-Mongo import-recovery checks are recorded in SOC_IMPORT_RECOVERY_HANDOFF.md. The four interruption boundaries, concurrent retry behavior, stale-worker rejection, and fresh application-process reload completed with exit code 0. This does not verify Mongo restart, host failure, backup/restore, Docker, browser, or production readiness.

| Gate | Pass condition | Current disposition |
|---|---|---|
| Login | Masked admin recovery, browser login, wrong password rejected, logout invalidates session | Local Windows/browser pending |
| Scan | Click Run Test; real API; explicit data source/model method; failed scan never appears safe | Backend acceptance passed; browser pending |
| Investigation | Selected sample matches incident; evidence and stage status present; no invented live progress | Added summary and backend tests; browser pending |
| Response | Every action explicitly classified as simulated, proposed, locally executed, or externally verified | Not accepted across modules |
| Review | Save verdict; refresh; correct record remains reviewed | Local-file API/reload passed; browser/Mongo pending |
| Report | Download from UI; open PDF; identifiers match incident | API PDF passed; UI/content review pending |
| Restart | Restart backend/Mongo; log in again; recover scan/review/PDF | Not verified here |
| Failure | Disconnect API/database or detector; visible error/degraded state; no mock success | Selected detector/pipeline tests passed; full outage testing pending |
| Production | All sensitive routes authenticated; safe filesystem boundaries; secrets/configuration, persistent storage, readiness, backup and recovery checked | Not accepted |

## Next work, in order

1. Reconcile this patch with the Windows demo/working-baseline fixes, preserving its environment and data. Do not reset either branch or overwrite local uncommitted changes.
2. Complete the browser walkthrough and Docker restart gates using the existing phishing Run Test screen.
3. Replace hardcoded dashboard metrics and show actual readiness per model/service. Remove silent mock success from the demo path.
4. Add explicit execution-mode labels to response results and UI. Keep demo response actions safely simulated until an integration is implemented and tested.
5. Record stage-start/stage-finish events at execution boundaries, persist a run ID, and expose polling. Show true events; no artificial delays or fabricated reasoning text.
6. Add a repeatable scenario selector and a compact run summary (samples, findings, failures, reports). Reuse existing APIs and seed support.
7. Enforce route authorization and complete deployment hardening before public hosting.

The recruiter story can be: select scenario, inspect a real classification and evidence, explain the response mode, record an analyst verdict, download the report, and demonstrate persistence. Present LLM reporting, continuous connectors and automatic retraining as remaining work until their acceptance gates pass.

## Pilot installation checklist update — 2026-11-04

| Gate | Status | Evidence / limitation |
|---|---|---|
| Configurable isolated topology | PASS (source/config) | Compose variables, internal Mongo default, separate data/report paths, and healthchecks are present; Compose parser not run because Docker Engine is unavailable. |
| Required secret validation | PASS (source) | Compose required-variable guards and backend JWT length validation inspected; no live startup verification in this run. |
| Production frontend/backend images | UNVERIFIED | Frontend Dockerfile/Nginx image and image-based backend path added; no image build performed. |
| Linux dependency install/model inference | BLOCKED | Windows host and stopped Docker Engine; lock metadata was previously checked only. |
| Four-module API workflow/PDF/reload | PASS (prior isolated Mongo) | Recorded in the four-module matrix; not repeated in this installation preflight. |
| Docker workflow and isolated restart | BLOCKED | Docker server probe timed out after 5 seconds. |
| Browser walkthrough | USER-REPORTED COMPLETE / NOT AGENT-OBSERVED | No browser automation performed. |
| Actual-model assistant evaluation | DEFERRED | No external/local inference invoked. |
| Production readiness | NOT CLAIMED | Pilot installation procedure only; backup exclusions and restart/crash gaps remain. |

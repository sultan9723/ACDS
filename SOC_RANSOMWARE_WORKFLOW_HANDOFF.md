# Ransomware investigation workflow handoff

Date: 2026-11-04

## Architecture decision

The canonical customer-supplied path is:

`POST /api/v1/ransomware/investigations/import` → shared
`PhishingInvestigationService.import_batch(event_kind="ransomware_behavior")`
→ existing `RansomwareOrchestratorAgent` detector/explainability pipeline
→ shared `phishing_investigations`, import, audit, and report services.

The existing `/ransomware/demo/*` and scanner routes remain compatibility/demo
paths. They were not replaced and prior records are not rewritten. The new
workflow does not create a ransomware-specific case, approval, audit, or
backup store.

## Contract and safety

The versioned import contract is `ransomware-telemetry-1.0` at the API level
(`schema_version: "1.0"`). Each record requires `source_record_id`, `event_id`,
`event_time`, `host_id`, `process_id`, `process_name`, and inert `command`
metadata. Optional fields are `user`, bounded `behavior`, and bounded
`observed_evidence`. Source, provenance, event time, ingestion time, and
source identifiers are persisted in the shared case event.

Requests are authenticated and limited to analyst/admin roles. The body is
stream-limited to 2 MiB and to 100 records; Pydantic rejects unknown fields.
No passwords, tokens, attachments, file reads, URL fetches, command execution,
encryption, host isolation, process termination, or blocking are performed.

Import identity is the existing `import_id` plus the namespaced source event
identity. Same content retries recover the durable import; changed content
under the same import ID returns 409. Event conflicts are explicit. Shared
Mongo unique indexes and case idempotency prevent duplicate durable cases.
Out-of-order telemetry is retained by event time; this first slice evaluates
each behavioral event independently because the existing ransomware detector
accepts command/behavior context rather than a changed threshold window.

The existing orchestrator now accepts an explicit `include_response=False`
mode for this import path. Detection and explainability run, but response
agent actions are deferred until the shared analyst decision → proposal-bound
approval → simulated execution path. A detector error creates a visible
`detection_failed` case and is never converted to safe. The UI and cases show
`model`, `heuristic`, or `unavailable`; this environment has no ransomware
model artifact, so actual runs were heuristic.

## Defects found and fixes

1. Ransomware had authenticated scanner/demo endpoints but no bounded
   customer telemetry import into the shared case queue. Added the import,
   status, and resume routes in `backend/api/routes/ransomware.py`.
2. The shared case service only understood email and credential events.
   Added `submit_ransomware`, event equivalence fields, detector evidence,
   failure state, ransomware response proposals, and report threat metadata
   in `backend/services/phishing_investigation_service.py`.
3. The existing orchestrator called its response agent as part of detection.
   Added an explicit detector-only `include_response` boundary in
   `backend/agents/ransomware_orchestrator_agent.py`; telemetry imports use it.
4. The first Mongo acceptance fixture generated a database name over Mongo's
   63-character limit when given a long configured prefix. The fixture now
   bounds the inherited prefix before appending its unique suffix. No
   application database was targeted.
5. Added compact JSON import/results controls to the existing
   `RansomwareList` and API helpers; the existing scenario selector/history
   remains available.
6. The ransomware page now opens the existing shared investigation panel for
   imported case IDs, preserving assignment, classification, approval,
   simulated completion, evidence reload, and case-bound report controls.

## Verification evidence

Passed:

- Exact authenticated API payload and shared lifecycle test:
  `backend/tests/test_ransomware_investigation_workflow.py` — included in the
  final focused run below.
- Ransomware demo plus workflow tests:
  `python -m pytest -q -p no:cacheprovider backend/tests/test_ransomware_investigation_workflow.py backend/tests/test_ransomware_demo.py`
  — **7 passed, 1 warning in 4.73s**.
- Cross-module host regression command covering ransomware, credential, and
  phishing workflows — **104 passed, 9 warnings in 10.00s** on the final
  working tree.
- Authenticated isolated Mongo command, with credentials read from local
  configuration in memory and never printed:

  ```powershell
  C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider backend/tests/integration/test_ransomware_workflow_mongo_acceptance.py
  ```

  **2 passed in 10.12s** on a fresh unique `acds_acceptance_<guid>`-derived
  database. It verified independent-process duplicate imports, one durable
  import/case, fresh service reload, evidence/provenance, classification,
  approval, report generation, quiesced logical backup, isolated restore,
  matching report metadata/PDF files, replay idempotency, and restored
  approval safety. It did not restart Mongo.
- Authenticated isolated Mongo command rerun after reliability coverage:
  `backend/tests/integration/test_ransomware_workflow_mongo_acceptance.py` —
  **3 passed in 31.31s**. Independent processes produced one stale
  assignment conflict, one approval winner, one simulated execution record,
  and one persisted simulated-execution audit entry. Changed actions after
  approval produced `StateConflict`; proposal restoration was required before
  execution.
- Frontend source/wiring test: `node tests/ransomware-demo-ui.test.cjs` —
  passed.
- Rendered frontend checks:
  `node tests/ransomware-investigation-rendered.test.cjs` — **2 passed**.
  These render the telemetry preview and shared ransomware case panel and
  verify visible controls/error wiring; they are not browser automation.
- Frontend lint: `npm.cmd run lint` — passed with zero findings.
- Frontend production build: `npm.cmd run build` — passed; existing
  Browserslist-age and bundle-size warnings remain.

The one API test initially failed because its synthetic command did not meet
the actual detector's existing suspicious rules; it was corrected to the
inert `vssadmin delete shadows /all /quiet` fixture. No detector threshold or
assertion was weakened.

## Not verified / limitations

- The ransomware model artifact is absent; no model-based effectiveness claim
  is made. Heuristic mode was observed.
- Browser click-through, Docker, live monitoring, customer detection
  effectiveness, Mongo restart/crash recovery, and visual PDF inspection were
  not performed.
- PDF content extraction is **UNVERIFIED**: the isolated environment had no
  `pypdf`, `pdfplumber`, `PyPDF2`, `fitz`, or `pdftotext` available. The prior
  API test confirmed only a valid `%PDF` response and matching report ID.
- Backup evidence is a quiesced logical export, not an atomic Mongo snapshot.
- Suspicious behavioral telemetry is not proof of a completed ransomware
  attack. All response actions are recommendations/simulations behind the
  existing approval gate.

## Pilot checklist update

- Ransomware authenticated telemetry import and shared case lifecycle: **PASS
  locally**.
- Heuristic detector execution and persisted evidence: **PASS locally**.
- Model-based ransomware validation: **DEFERRED**.
- Isolated authenticated Mongo backup/restore and replay safety: **PASS** for
  the scoped test described above.
- Independent-process assignment/approval/execution and proposal binding:
  **PASS** for the scoped Mongo test.
- Rendered frontend case/import controls: **PASS** for SSR interaction
  coverage; browser click-through remains unverified.
- Browser and Docker acceptance: **UNVERIFIED**.
- Production/customer detection readiness: **NOT CLAIMED**.

## Synthetic ransomware challenge — 2026-11-06

Added the inert fixture `test_cases/ransomware_synthetic_challenge.json` and
the isolated evaluator `test_cases/evaluate_ransomware_synthetic_challenge.py`.
The three scenarios use telemetry descriptions only:

1. ordinary document read/save activity;
2. benign bulk backup/build activity;
3. suspicious rapid writes/renames with an observed
   `vssadmin delete shadows /all /quiet` command description.

No files were created, renamed, encrypted, read, or executed. The evaluator
uses the existing `ransomware-telemetry-1.0` import contract and shared
`PhishingInvestigationService.import_batch(event_kind="ransomware_behavior")`
path. It invokes the existing orchestrator with response execution disabled;
the isolated alert logger was also disabled so no configured application
database was touched.

Exact sanitized command:

```powershell
$env:ACDS_MONGO_ACCEPTANCE='1'
$env:ACDS_MONGO_TEST_URI='<authenticated local URI with authSource=admin>'
$env:ACDS_MONGO_TEST_DB='acds_acceptance_<unique-prefix>'
$env:PYTHONPATH='backend;.'
python test_cases/evaluate_ransomware_synthetic_challenge.py
```

The command used one fresh authenticated `acds_acceptance_*` database and
completed in **8.8s**. The result artifact is
`test_cases/ransomware_synthetic_challenge_result.json`.

| Scenario | Expected alert | Observed alert | Mode | Triggered rules/features | Case evidence |
|---|---|---|---|---|---|
| Ordinary file activity | No | No | `heuristic` | None | Synthetic ordinary read/save rationale |
| Benign backup/build | No | No | `heuristic` | None | Synthetic backup/build rationale |
| Suspicious rapid writes/renames | Yes | Yes | `heuristic` | `shadow_keywords`, `service_kill_keywords`, `suspicious_keywords` | Observed shadow-copy deletion description plus explainability evidence |

All three cases persisted with status `detected`, response status
`not_proposed`, and no response pipeline. The suspicious case had risk score
100 / `CRITICAL`; its supporting detector features were three shadow keyword
hits, one service-kill keyword hit, and the observed suspicious keywords
`vssadmin`, `delete shadows`, `vss`, and `shadow`. False alerts: **0**.
Misses: **0**. Persisted case count: **3**.

The local ransomware model artifact was unavailable, so all observed modes
were heuristic fallback; no model-based effectiveness claim is made. A first
attempt with `PYTHONPATH='.'` produced explicit `detection_failed` cases
because the runtime could not import backend agents; it was not counted as a
detector result. The successful rerun used the existing `backend;.` import
environment.

This is a synthetic challenge, not a real-world ransomware benchmark. It does
not establish customer detection effectiveness, model performance, browser or
Docker acceptance, Mongo crash recovery, or production readiness. No
thresholds, detector rules, or enforcement behavior were changed.

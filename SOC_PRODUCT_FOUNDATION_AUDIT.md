# ACDS SOC Product Foundation Audit

Audit date: 2026-11-03  
Branch: `demo/recruiter-verification`  
Commit inspected: `956ebf0 chore: close local demo acceptance`  
Scope: source, tests, dependency manifests, module specifications, migrations, and existing handoffs. No Docker commands, deployment, reset, cleanup, or feature implementation was performed for this audit.

## Executive assessment

ACDS is a useful prototype foundation for a single-organization security-analysis workstation. It already has a FastAPI service boundary, JWT authentication, Mongo persistence adapters, module-specific detectors, analyst feedback paths, report generation, safe simulated response records, migrations, and a testable React client. The strongest reusable slice is authenticated single-item phishing analysis with persisted scan/threat/feedback/report records.

It is not yet a customer-operated SOC product foundation. The principal gaps are the absence of a common organization/tenant and case model, inconsistent persistence contracts and local-file fallbacks, no durable approval workflow covering every response path, incomplete audit/tracing, and no controlled model/data lifecycle. Installation has a development Docker Compose shape but lacks the operational controls needed for customer ownership. The current demo code proves selected workflows, not end-to-end customer operation.

No real event collector, live Mongo restart/recovery, backup/restore, browser click-through, Docker runtime, production secrets management, or production model artifact was verified in this environment.

## Evidence and classification

The classifications below mean:

- **Implemented and verified:** supported by the inspected implementation and a named automated test or recorded test result. A live external dependency is not implied.
- **Implemented but unverified:** code exists, but this audit did not exercise the required runtime or external dependency.
- **Partial:** a useful fragment exists, but important product semantics or consistency are absent.
- **Missing:** no supporting implementation was found.
- **Demo-only:** intentionally inert, curated, simulated, or fallback behavior that must not be represented as a production capability.

The available requirements are module specifications, not a consolidated SOC requirements document: `specs/phishing-detection/spec.md` and `specs/credential-stuffing/technical-spec.md`. `SECONDARY_MODULE_AUDIT.md`, `MALWARE_DEMO_HANDOFF.md`, and `RANSOMWARE_DEMO_HANDOFF.md` were also inspected. Some older handoff statements are stale: for example, the current ransomware router uses a router-level `Depends(get_current_user)` in `backend/api/routes/ransomware.py`, despite older unauthenticated-route wording.

## Current architecture and trust boundaries

```text
React/Vite client
  -> Axios API client with bearer-token interceptor
  -> FastAPI routers
       -> JWT/auth and role checks
       -> module services and fixed coordinator pipelines
            -> detector/model or rule fallback
            -> explanation/evidence
            -> optional response recommendation/simulation
       -> Mongo collections and local JSON/PDF stores
  -> PDF/report download
```

Trust boundaries:

1. The browser is an untrusted client. It holds a bearer token and can request module APIs; the server must enforce all authorization. `frontend/src/utils/api.js` supplies the client token behavior, while `backend/api/routes/auth.py` provides `get_current_user` and `get_current_admin`.
2. FastAPI is the principal policy boundary. `backend/main.py` registers the routers and applies authentication to selected routers, but authorization is not uniformly tenant-scoped. Several module routes also retain legacy behavior and local fallbacks.
3. Mongo is the intended durable store. `backend/database/connection.py` performs ping/collection checks and exposes health state. `backend/database/models.py` defines Pydantic/Mongo-oriented models, but many services persist raw dictionaries instead of one shared domain schema.
4. The detector/model boundary is local Python code and optional joblib artifacts. `backend/ml/phishing_service.py`, `backend/ml/malware_service.py`, and `backend/ml/ransomware_service.py` load artifacts when available and otherwise fall back to rules. `backend/src/services/phishing_detection` is a second, parallel phishing implementation.
5. Local files are also trust and durability boundaries: phishing degraded storage, blocked-sender state, incidents, reports, and ransomware response audit records use files under `backend/data` or `reports`. These are not a substitute for a customer-owned durable/audited store.
6. Response execution is not a host-enforcement boundary in the demo services. `backend/services/ransomware_response_orchestration_service.py` writes safe simulated/recommended records. However, `backend/config/settings.py` still contains hard-coded auto-response flags, and legacy threat routes expose actions such as block/quarantine/restore. This needs one explicit policy boundary before customer operation.

The orchestrator classes are fixed Python pipelines. `backend/agents/ransomware_orchestrator_agent.py` and the phishing agents coordinate detection, explanation, response, alerting, and reporting; they are not autonomous LLM planning agents.

## Requirements-to-code gap matrix

| Capability | Evidence in source | Status | Product gap / acceptance condition |
|---|---|---|---|
| Event ingestion | `backend/api/routes/threats.py:scan_email`, `scan_emails_batch`, `quick_scan`; module demo routes | Partial; some demo/test-recorded | These are API submissions (the legacy `/threats` router is not globally authenticated in `backend/main.py`; only selected test-run routes declare `get_current_user`) and curated demos, not a collector for customer event streams. Define one versioned envelope, auth, size limits, idempotency, and source identity. |
| Normalization | `threats.py:_normalize_scan_email`, `_normalize_threat`; `backend/ml/preprocess.py:extract_email_features`; `backend/ml/*_preprocess.py` | Partial | Normalization differs by module and is not persisted as a common canonical event with schema/version/source metadata. |
| Detection | `backend/ml/phishing_service.py:detect_phishing`, `backend/ml/malware_service.py`, `backend/ml/ransomware_service.py`; rule fallbacks | Implemented and test-recorded | Runtime model availability and artifact compatibility remain unverified. Responses must expose model versus heuristic/rule mode consistently. |
| Detection evidence | `backend/api/routes/threats.py` lifecycle fields; phishing explanation services; module-specific evidence builders | Partial | Evidence is module-shaped and sometimes duplicated. There is no common immutable evidence envelope tied to a case and detector version. |
| Orchestration | `backend/agents/*_orchestrator_agent.py`; `backend/src/services/phishing_detection/orchestrator_agent.py` | Partial | Fixed pipelines exist, but parallel implementations and inconsistent contracts make cross-module behavior difficult to govern. |
| Investigation/case persistence | `backend/database/models.py`; `threats`, `email_scans`, `incidents`, `alerts`, module demo collections | Partial | No common `organization_id`/`case_id`/assignment/state model. `scan_id`, `threat_id`, `incident_id`, `run_id`, and `report_id` are not one consistent investigation graph. |
| Historical evidence | `backend/src/services/phishing_detection/database.py:IncidentDatabase`; module repositories/demo services; local stores | Partial; some test-recorded | Retrieval exists per module, but Mongo/live restart, cross-record referential integrity, and durable retention were not verified. |
| PDF/report association | `backend/api/routes/threats.py`; `backend/services/ransomware_incident_report_service.py`; report services | Partial; demo/test-recorded | Reports are generated on demand and may use local metadata/files; a central immutable report-to-case association and storage policy is missing. |
| Authentication | `backend/api/routes/auth.py:create_token`, `verify_token`, `get_current_user`; auth tests | Implemented and test-recorded | JWT and password auth exist. Key rotation, session/device management, and customer deployment secret handling are not implemented. |
| Authorization/RBAC | `auth.py:get_current_admin`; route dependencies; `backend/database/models.py:UserRole` | Partial | Route registration and route-level role checks are inconsistent; route models limit registration roles to admin/user while model enum includes analyst/viewer. No tenant boundary or object-level authorization exists. |
| Customer configuration | `backend/config/settings.py:Settings`; `.env.example`; bootstrap admin settings | Partial | Configuration is process/env based and global. No organization-scoped policy/configuration entity or admin UI/API was found. |
| Response recommendations | `backend/services/response_action_status.py`; ransomware safe response service; phishing response services | Implemented for selected safe demo paths | Status normalization and simulated audit records are reusable. Coverage is not universal, and legacy hard-coded auto-response settings are unsafe as a product policy. |
| Approval boundary | `backend/services/ransomware_response_orchestration_service.py:execute_action` records safe action state | Partial/demo-only | No shared durable approval request, approver identity, expiry, authorization decision, execution result, or deny-by-default enforcement for every response tool. |
| Execution records | ransomware local audit JSON and in-memory state; auth `audit_logs`; module-specific records | Partial | Records are fragmented, not a common append-only audit stream, and not consistently correlated to user, case, approval, and input event. |
| Agent/service traces | `backend/core/logger.py`; lifecycle trace fields in threats route | Partial | Basic logs and some pipeline trace objects exist. No correlation ID propagation, structured central log schema, metrics, distributed tracing, or tamper/retention policy. |
| Dataset preparation | `backend/services/phishing_dataset.py:PhishingDatasetLoader`; `ml_training/*` notebooks/script | Partial | Loader and curated fallback exist. Training material is notebook/script based; there is no reproducible dataset snapshot registry or provenance/checksum contract. |
| Training | `ml_training/train_credential_stuffing.py`; notebooks | Partial; unverified | Training entry points exist, but no controlled job, artifact registry, evaluation gate, or production promotion process was found. |
| Evaluation | `backend/services/phishing_evaluation.py`; tests; model info paths | Partial | Metric calculation exists, but no required baseline/threshold policy, dataset version linkage, drift monitoring, or promotion gate. |
| Model loading/versioning | `backend/ml/*_service.py` joblib loading and `model_info.json` support | Partial | Load-on-start and metadata are present. No atomic version selection, checksum/signature, rollback, compatibility check, or persisted active-model decision was found. |
| Installation | `backend/Dockerfile`, `docker-compose.yml`, `Makefile`, migrations | Partial; Docker unverified | Compose provides Mongo and a backend shape, but image/dependency pins, non-root runtime, TLS/reverse proxy, healthcheck/readiness, and an operator upgrade path are absent or unverified. |
| Secrets | `.env.example`, `settings.py` | Partial | JWT secret validation and env loading exist. Secrets remain environment/file based; no secret manager, rotation procedure, or documented safe backup/restore boundary was found. |
| Backups/recovery | Mongo named volume in `docker-compose.yml`; local files | Missing | No backup, restore, point-in-time recovery, export verification, disaster-recovery test, or report/object-store policy was found. |
| Operational health | `backend/main.py` startup checks; `connection.py` health state; `/health` | Partial; live runtime unverified | Startup checks Mongo/migrations/model/orchestrator state, but there is no verified customer deployment, separate readiness/liveness semantics, alerting, capacity limits, or operational telemetry. |
| Testing | `backend/tests`, `frontend/tests`, existing handoff test records | Implemented and test-recorded | Good module/demo regression coverage. Most evidence is mocked/local; live Mongo, restart recovery, browser, and Docker acceptance remain unverified. |

## Trace of the existing workflows

### 1. Ingestion and normalization

The smallest existing production-shaped entry point is the JSON `POST /api/v1/threats/scan`, implemented by `backend/api/routes/threats.py:scan_email` with `EmailScanRequest`. It extracts/normalizes email fields, calls the phishing service/orchestration path, and persists scan/threat records through `save_scan_to_database` and `save_threat_to_database`. Batch and quick scan endpoints are also present. This is operator/API ingestion, not a mail gateway, webhook, syslog, or endpoint collector. The current legacy threats router is not protected by a router-level dependency in `backend/main.py`, so authentication must be added before this endpoint is recommended as a customer boundary. The phishing specification explicitly keeps real-time email ingestion out of MVP scope (`specs/phishing-detection/spec.md`), so a customer-operated SOC cannot yet claim broad event ingestion.

Module demos use fixed inert catalogs and payloads in the respective demo services. These are valuable deterministic fixtures but are **demo-only**, not customer telemetry.

### 2. Detection and orchestration

The phishing runtime service loads a joblib model when available and otherwise uses keyword/feature rules (`backend/ml/phishing_service.py:load_model`, `detect_phishing`, `analyze_email`). Malware and ransomware have equivalent optional-artifact/rule paths. Phishing also has a second agent stack under `backend/src/services/phishing_detection` (`DetectionAgent`, `OrchestratorAgent`, `ExplainabilityAgent`, `ResponseAgent`, `ReportGenerator`). This duplication is a concrete maintenance and policy risk: it is not safe to assume that route behavior and agent behavior share the same detector, evidence, or lifecycle semantics.

The ransomware demo path is better bounded: `backend/agents/ransomware_orchestrator_agent.py:process_command` coordinates fixed detection, explainability, safe response recommendation, and alerting; `backend/services/ransomware_response_orchestration_service.py` records safe simulated actions. It never proves host isolation, process termination, encryption, deletion, or other enforcement and must remain described that way.

### 3. Investigation, persistence, and historical evidence

The data layer contains separate collections for `users`, `threats`, `email_scans`, `feedback`, `alerts`, `audit_logs`, and `reports` (`backend/database/migrations/versions/v001_initial_schema.py`). Phishing adds lifecycle/activity indexes (`v008_phishing_persistence_indexes.py`, `v009_phishing_lifecycle_indexes.py`), while module demos add module-specific run/report stores. `backend/src/services/phishing_detection/database.py:IncidentDatabase` persists incidents and reloads them, and the demo services reload their own histories.

This is not a case-management schema. There is no common case identifier, organization/customer identifier, analyst assignment, evidence immutability marker, or explicit referential-integrity/transaction boundary tying event → detection → decision → response → report. Mongo `ObjectId` values and datetimes are handled differently across raw dict services, Pydantic models, and local JSON stores; the recent malware/ransomware patches add explicit recursive serialization in those demo paths, but that does not establish a platform-wide serialization contract.

Retention is also inconsistent. `v002_add_threat_ttl_index.py` adds a 90-day TTL behavior for selected resolved/false-positive threats, while the phishing specification calls for one-year retention. The migrations do not establish the same policy for incidents, evidence, reports, feedback, response records, or local files.

### 4. Authentication, authorization, and customer configuration

`backend/api/routes/auth.py` implements bcrypt password hashing, login, JWT issuance, token verification/revocation, admin-only user operations, lockout/rate limiting, and best-effort auth audit insertion. This is a reusable authentication foundation and is covered by security tests in `backend/tests/security`.

Authorization is not a customer boundary. The route code relies on admin/user roles and route dependencies, while `backend/database/models.py` defines additional `analyst` and `viewer` roles. No `organization_id`, customer-owned namespace, object-level policy, or cross-tenant query filter was found. `backend/config/settings.py` provides process-wide environment configuration and bootstrap settings, not customer-scoped configuration. Database-unavailable fallback behavior in auth/local stores further needs an explicit fail-closed policy before deployment.

### 5. Response tools, approvals, and execution records

The safe ransomware service is the clearest reusable boundary: `build_recommendations`, `execute_action`, and `orchestrate` produce recommendations and local audit records without host-side enforcement. `backend/services/response_action_status.py` provides normalized action status/execution-mode vocabulary. Phishing legacy routes still expose block/quarantine/restore operations (`backend/api/routes/threats.py:block_sender`, `unblock_sender`, `restore_from_quarantine`), and global settings contain auto-response flags. Therefore the repository has both a safe demo path and older enforcement-shaped surfaces. A product policy must explicitly make all response tools recommendation/approval gated and deny-by-default until a shared approval service exists.

There is no durable common execution record with request ID, case ID, approver, approval timestamp/expiry, target, before/after state, result, error, and operator identity. Ransomware’s JSON audit file is useful test evidence but is not sufficient for customer auditability.

### 6. Agent/service traces and audit records

`backend/core/logger.py` is a minimal standard logger. Auth records events into `audit_logs` through `record_auth_audit_event`; ransomware safe actions record a local JSON timeline; phishing embeds lifecycle/activity fields. These are separate mechanisms. There is no consistent correlation ID from ingestion through report, no central event schema, tamper protection, export, retention policy, metrics, or tracing backend. “Agent” logs describe pipeline stages, not independent autonomous actions.

### 7. Dataset, training, evaluation, loading, versioning, rollback

`backend/services/phishing_dataset.py:PhishingDatasetLoader` normalizes local CSV/JSON/JSONL inputs and provides curated fallback samples. `backend/services/phishing_evaluation.py:evaluate_phishing_prediction` and `summarize_phishing_evaluations` calculate evaluation summaries. `ml_training/train_credential_stuffing.py` and notebooks under `ml_training` are training entry points.

The inspected implementation does not provide a reproducible dataset registry/snapshot, artifact registry, signed/checksummed model, model compatibility gate, active-version record, canary rollout, drift monitoring, or rollback command. Model services load a file path and fall back to rules; `model_info.json` is metadata, not a lifecycle control plane. Training/evaluation notebooks and mock/unit tests must not be treated as evidence that a production model was trained, loaded, or evaluated in this environment.

### 8. Installation, secrets, backups, recovery, operational health

`backend/Dockerfile` and `docker-compose.yml` provide a development deployment shape with a backend, Mongo, Mongo Express, and named Mongo volume. The frontend service is commented out. The image does not establish a pinned lockfile, non-root user, TLS termination, backup job, restore test, or migration rollback procedure. Mongo Express uses a floating `latest` image. `Makefile` has setup/test/lint and Docker convenience targets, but no backup/recovery or operator upgrade workflow.

`backend/main.py` runs startup checks for database/migrations/model/orchestrator readiness and exposes `/health`; `backend/database/connection.py` pings and validates Mongo. This is a useful health foundation but was not live-verified here. No secrets manager, rotation, encrypted-at-rest policy, customer backup ownership, or recovery objective was found.

## Data schema and persistence limitations

The durable schema is currently a collection of module-shaped records:

| Record | Current evidence | Limitation |
|---|---|---|
| User | `backend/database/models.py:User`; `auth.py` | No organization/customer key; role vocabulary differs between model and route. |
| Email scan | `models.py:EmailScan`; `threats.py:save_scan_to_database` | Scan-centric and phishing-specific; raw dict fields and lifecycle fields are not a platform event schema. |
| Threat | `models.py:Threat`; `threats.py:save_threat_to_database` | Separate from scan and incident; TTL policy is narrower than required retention. |
| Incident | `backend/src/services/phishing_detection/models.py:Incident`; `IncidentDatabase` | Exists in the parallel phishing stack, not a shared case entity across modules. |
| Feedback/review | `auth.py`/phishing review services and module-specific stores | Analyst decision is not universally linked to a case and response approval. |
| Alert | `models.py:Alert`; orchestrator alert paths | No common alert-to-case-to-action graph. |
| Report | `models.py:Report`; module report services | Local PDFs/metadata and Mongo records have no universal content hash/version/retention contract. |
| Audit/execution | `audit_logs` plus ransomware JSON | Fragmented, non-uniform, and not a durable append-only execution ledger. |
| Demo run | malware/ransomware/credential demo services | Inert fixtures with run IDs; useful for demos, not production telemetry. |

Serialization is a known cross-cutting risk. Pydantic JSON encoders exist, but services returning raw Mongo dictionaries need explicit conversion of BSON `ObjectId`, datetimes, and nested values. The malware and ransomware demo serializers address their own paths; that fix should not be generalized by `default=str`, because it would conceal schema errors and make identifiers ambiguous.

## Reusable foundations and concrete defects

Reusable foundations:

- FastAPI route composition, typed request models, dependency-based bearer authentication, and admin checks (`backend/main.py`, `backend/api/routes/auth.py`).
- Mongo connection/migration health checks (`backend/database/connection.py`, `backend/database/migrations`).
- Detector interfaces with explicit model/rule fallback behavior (`backend/ml/*_service.py`).
- Phishing normalization, evidence, review, lifecycle, report, and evaluation fragments (`backend/api/routes/threats.py`, `backend/services/phishing_*`, `backend/src/services/phishing_detection`).
- Safe response recommendation/status/audit mechanics (`backend/services/response_action_status.py`, `backend/services/ransomware_response_orchestration_service.py`).
- Regression tests for the four module demos and selected auth/workflows (`backend/tests`, `frontend/tests`).

Concrete defects or risks:

1. No shared canonical event/case/tenant schema; cross-module history is not a consistent investigation record.
2. Two phishing implementations create detector, persistence, and report drift risk.
3. Database/local-file fallback can turn an unavailable dependency into a degraded store without a customer-visible durability guarantee.
4. Model availability, rule fallback, and version evidence are not governed by one runtime contract.
5. Legacy response settings and routes advertise enforcement-shaped operations alongside safe simulation; a single deny-by-default policy is missing.
6. Auth is not tenant-aware and role policy is inconsistent.
7. Audit/tracing is fragmented and lacks correlation, integrity, retention, and export.
8. Backup, restore, upgrade, rollback, and recovery procedures are absent.
9. Dependency/image reproducibility and operational hardening are incomplete.
10. Demo tests prove deterministic fixtures, not external event ingestion, live Mongo restart recovery, or customer-hosted operation.

## Single-organization customer-hosted feasibility

**Current answer: feasible only as a controlled technical prototype, not as an operational SOC product.** A technically experienced operator could start the backend and Mongo-shaped Compose stack, configure a JWT secret and database credentials, and use authenticated API/UI flows. That conclusion is based on source inspection, not a live Docker test.

For a customer to safely own the installation, the minimum missing controls are: a versioned installation contract; pinned/reproducible dependencies and images; non-root/TLS deployment guidance; organization-scoped authorization; durable case and audit schemas; backup/restore and migration rollback; secret rotation; health/readiness and operational alerts; explicit response approval; and a verified model artifact/fallback policy. Until those exist, the system should be positioned as an analyst-facing demo or lab deployment.

## Recommended smallest first ingestion source

Use the existing single-email JSON endpoint, `POST /api/v1/threats/scan` in `backend/api/routes/threats.py:scan_email`, as the first ingestion adapter after adding the missing route dependency. It already accepts a bounded email-shaped payload, normalizes it, calls the phishing detector/orchestration path, and persists scan/threat records. This is smaller and more useful than introducing IMAP, a mail gateway, SIEM integration, or a new framework.

The recommendation is not to call the endpoint a production collector. First harden its contract with a canonical event envelope, source/customer identity, idempotency key, payload limits, explicit detector mode/version, and durable case linkage. Then a customer-owned mail/webhook adapter can feed the same contract without changing detection logic.

## Recommended vertical slice

Build one end-to-end, non-enforcing path around that existing endpoint:

1. Authenticated email event submission with an idempotency key and source metadata.
2. Canonical normalization into a versioned event record.
3. One detector/orchestrator execution producing explicit model/rule mode, detector version, evidence, and correlation ID.
4. Persist one investigation/case record linking event, detection, evidence, and report.
5. Analyst decision (`true_positive`, `false_positive`, or `needs_review`) persisted with user and timestamp.
6. Generate a safe response recommendation; require an authenticated approval record before writing a simulated execution record.
7. Make the full audit chain queryable and reloadable after restart; generate a matching PDF by case ID.

Acceptance criteria: unauthenticated requests are rejected; repeated idempotency keys do not duplicate cases; all identifiers are JSON-safe; detector mode/version and evidence survive reload; analyst decision and approval are linked to the case; simulated response cannot execute host actions; audit records contain actor/correlation/case/approval/result fields; report lookup is case-specific; and a restart/recovery test demonstrates durable retrieval.

## Prioritized backlog

| Priority | Work | Dependencies | Acceptance criteria |
|---|---|---|---|
| P0 | Define canonical event, case, evidence, decision, approval, and audit schemas with organization key | None; use existing Mongo | JSON-safe versioned schemas; stable IDs; indexes; case graph links; migration and fixtures. |
| P0 | Make the first phishing path use one detector/orchestrator and durable case persistence | P0 schemas | `POST /threats/scan` produces one case with event, evidence, mode/version, and reloadable history. |
| P0 | Enforce tenant/object authorization and deny-by-default response policy | P0 schemas; auth | Every query is organization-scoped; analyst/admin actions are explicit; no response path bypasses approval. |
| P0 | Add immutable correlated audit/execution records | P0 schemas; approval policy | Ingestion, detection, decision, approval, report, and simulated response are linked and queryable. |
| P1 | Remove or isolate parallel phishing runtime implementations | P0 vertical slice | One documented production path; tests exercise it; unused legacy route behavior is not silently active. |
| P1 | Establish model/data lifecycle | P0 case/evidence contract | Dataset snapshot, model artifact checksum/version, evaluation report, promotion gate, active version, and rollback test. |
| P1 | Add backup/restore and upgrade/recovery procedures | Stable schema/migrations | Automated export/restore verification, documented RPO/RTO, migration rollback strategy, report preservation. |
| P1 | Harden installation and operations | Recovery plan | Pinned dependencies/images, non-root runtime, readiness/liveness, secret rotation, TLS boundary, resource limits, alerts. |
| P2 | Add one customer adapter to the canonical event contract | P0 ingestion contract | Adapter is idempotent, rate-limited, observable, and can replay safely; no detector duplication. |
| P2 | Cross-module case federation and additional sources | Stable case/audit model | Malware, ransomware, and credential events use the same investigation graph and policy boundary. |

## What was and was not verified here

### Source and recorded automated evidence

Inspected: current commit/status, module source, route registration, auth/config, migrations, Docker/Make/dependency manifests, tests, specifications, `SECONDARY_MODULE_AUDIT.md`, `MALWARE_DEMO_HANDOFF.md`, `RANSOMWARE_DEMO_HANDOFF.md`, and other existing handoffs. Existing handoffs record successful focused and combined backend tests and frontend tests/lint/build for the demo work. Those results were treated as recorded evidence, not as a new live acceptance run in this audit.

### Not verified in this environment

- Docker engine/container connectivity, image rebuild, running Mongo, migrations against a live database, or restart/recovery.
- Browser click-through or visual behavior.
- A customer mail/event source, real SIEM/EDR integration, or production ingestion volume.
- Presence, integrity, compatibility, or evaluation of production model artifacts at runtime.
- Backup/restore, disaster recovery, key rotation, TLS, production secrets handling, and operational alerting.
- Multi-user/multi-organization isolation and adversarial authorization testing against a live store.

These gaps prevent a production-readiness conclusion. The appropriate next milestone is the P0 vertical slice above, with live Mongo restart and approval/audit acceptance tests before adding more integrations or autonomous behavior.

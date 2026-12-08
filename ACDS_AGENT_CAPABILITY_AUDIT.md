# ACDS agent capability audit

Date: 2026-11-03  
Commit inspected: `956ebf0` (`chore: close local demo acceptance`)  
Scope: source and test inspection only. No feature implementation, model download, provider call, browser automation, Docker command, or application/Mongo restart was performed for this audit.

## Evidence standard

The words `agent`, `orchestrator`, and `AI` in names or documentation are not treated as evidence. A claim is marked **supported** only where the implementation and a relevant test or recorded result show the behavior; **implemented/unverified** means the code exists but this audit did not exercise the live dependency; **partial** means an important control is incomplete; **demo-only** means the behavior is intentionally inert or simulated; and **missing** means no supporting implementation was found.

The worktree is already substantially modified from the inspected commit, including `backend/agents/orchestrator_agent.py`, `backend/api/routes/threats.py`, demo handoffs, and the phishing investigation/recovery implementation. Generated `frontend/node_modules` changes and runtime data were left untouched. No existing release-checklist file exists by that name; the release-gate table in `DEMO_ACCEPTANCE_AUDIT.md` is the closest existing checklist and is updated separately.

## Current architecture and trust boundaries

The relevant phishing path is:

`React client -> authenticated FastAPI route -> PhishingInvestigationService -> existing agents.OrchestratorAgent -> detector/explainability/response stages -> Mongo or explicitly configured local persistence -> investigation/report/PDF responses`.

The browser is untrusted; token-derived identity is supplied by `backend/api/routes/auth.py:get_current_user` and checked in `backend/api/routes/threats.py`. The service and database are the policy boundary. The detector may load a local joblib artifact or use a rule fallback. Response APIs in the investigation slice are approval-gated simulations, but legacy threat routes still expose enforcement-shaped names such as `block_sender` and `restore_from_quarantine`; this is a product-policy risk, not evidence of an agent.

## Capability findings

| Capability | Finding | Evidence |
|---|---|---|
| Actual trained-model inference | **Implemented and test-recorded for phishing; runtime deployment unverified.** `backend/ml/phishing_service.py:PhishingDetectionService._load_model` loads `phishing_model.pkl` with `joblib`, and `predict` calls `predict_proba`/`predict`. `backend/ml/models/phishing_model.pkl` and `model_info.json` are present; metadata describes a TF-IDF + Logistic Regression artifact. | `backend/tests/phishing_detection/test_demo_api_acceptance.py` constructs `DetectionAgent`, asserts `model is not None`, and asserts `model_used` and `ml_model` lifecycle metadata. This is local test evidence, not Docker or production evidence. |
| Heuristic fallback | **Supported.** | `backend/ml/phishing_service.py:predict` calls `_fallback_detection` when no model is loaded; `backend/src/services/phishing_detection/detection_agent.py:_rule_based_detect_phishing` implements keyword/suspicious-URL rules. `backend/tests/phishing_detection/unit/test_phishing_detection_module.py` covers rule behavior and the missing-model fallback. |
| Actual LLM calls | **Missing.** | A source search found no OpenAI, Anthropic, Ollama, LangChain, chat-completion, or equivalent provider/client call in application source. The current model boundary is joblib/scikit-learn, not a generative model. |
| Model-directed action selection | **Missing.** | `backend/agents/orchestrator_agent.py:OrchestratorAgent.process_email` calls detection, explanation, then response in fixed Python stages. The response stage is selected by `is_phishing`, severity, and the response agent's rules; no model output is parsed into a tool name or plan. |
| Callable tools and validated contracts | **Partial.** | There are ordinary service methods and HTTP endpoints, not an allowlisted agent-tool registry with per-tool schemas. `backend/api/routes/threats.py` has Pydantic request models and role checks for investigation decision/approval/execute; `backend/services/phishing_investigation_service.py` has typed state transitions. Legacy response methods remain broader and fragmented. |
| Persisted investigation state | **Implemented and test-recorded for the phishing slice.** | `backend/services/phishing_investigation_service.py:submit`, `import_batch`, `claim_import_record`, `update_import_record`, and `resume_import` persist event, detection, evidence, pipeline trace, detector mode/version, case status, decisions, response state, report ID, and audit events. `backend/tests/integration/test_phishing_mongo_acceptance.py` records the fresh-process Mongo recovery runs in `SOC_IMPORT_RECOVERY_HANDOFF.md`. |
| Tool/agent execution traces | **Partial.** | `OrchestratorAgent.process_email` emits stage callbacks and stores lifecycle trace fields; `PhishingInvestigationService` stores audit events. These are pipeline/audit records, not a generic agent trace containing tool-call contracts, inputs/outputs, budgets, or model decisions. `backend/core/logger.py` is a basic logger; no central trace/metrics contract was found. |
| Human approval and execution boundary | **Implemented for the phishing slice, demo-only response.** | `backend/api/routes/threats.py:decide_phishing_investigation`, `approve_phishing_response`, and `execute_phishing_response` are separate endpoints. `PhishingInvestigationService:decide`, `approve_response`, and `execute_response` enforce state transitions, persist actors/audit events, and record simulated completion. The response is not host enforcement. Existing legacy response routes mean this is not yet a universal platform-wide boundary. |
| Pause/resume | **Partial, workflow recovery only.** | `resume_import` and the Mongo lease/retry logic recover interrupted imports; this is not a paused model-driven agent. No generic agent checkpoint, human pause, or resumable tool plan exists. |
| Limits and cancellation | **Partial.** | Import routes enforce bounded request/record/field sizes and the recovery service has leases and bounded record work. No agent step/time/token budget or cancellation API exists. Frontend cancellation in some module upload components is client-side UI state, not backend execution cancellation. |
| Failure behavior | **Implemented for investigated phishing failures; broader platform behavior partial.** | `PhishingInvestigationService` records `detection_failed` and does not classify it safe; atomic/lease checks reject stale writes. `backend/tests/phishing_detection/test_failure_semantics.py` covers failed lifecycle semantics, and the Mongo recovery handoff records interruption/stale-worker results. Cross-module legacy stores and response paths are not one failure contract. |
| Agent evaluations | **Missing as agent evaluations; partial detector evaluation.** | `backend/services/phishing_evaluation.py` computes per-sample classification metrics and `phishing_test_run_service.py` uses it. This evaluates detector predictions, not an agent's tool selection, evidence quality, unsafe-action rate, latency, or recovery behavior. Training notebooks and `model_info.json` are not a promotion/evaluation registry. |
| Prompt-injection defenses | **Not applicable to the current non-LLM path; missing for a future LLM agent.** | The import path accepts bounded email metadata/text and does not fetch URLs or execute attachments, but there is no prompt isolation, untrusted-content labeling, tool allowlist, or injection evaluation because no LLM call exists. |
| Customer/organization boundary | **Missing/partial.** | Auth and role checks exist, but the inspected case schema and queries do not establish a general organization key/object policy. This prevents treating the current named agents as customer-isolated autonomous operators. |

## What the existing agents actually are

The current “agents” are service classes coordinating a fixed pipeline. `OrchestratorAgent` initializes `DetectionAgent`, `ExplainabilityAgent`, and `ResponseAgent`; its `process_email` method emits stage events and calls them in order. The phishing detector either invokes the local classifier or deterministic rules. The response agent may write local state or return simulated/recommendation records depending on the path. This is useful orchestration and explainability plumbing, but it is not autonomous LLM planning, self-directed tool use, or independent goal pursuit.

The same caution applies to ransomware and malware. Their orchestrators coordinate fixed detection/explanation/response/report stages. The existing handoffs and tests correctly describe those demos as inert/simulated; their names do not establish agentic capability.

## Recommended bounded phishing investigation agent

The smallest useful agent should be a read-only analyst assistant layered on the existing persisted case workflow, not a replacement detector or response executor.

* **Analyst outcome:** a concise case brief with a verdict recommendation, confidence/severity, evidence-linked indicators, uncertainty, and recommended next read-only checks.
* **Model-selected actions:** choose from an explicit allowlist such as `read_case`, `read_event_metadata`, `read_persisted_evidence`, `run_existing_detector`, `read_related_cases`, and `read_report_metadata`. Each tool should have a versioned Pydantic input/output contract and a backend permission check. No response approval, execution, email delivery, URL fetch, attachment handling, quarantine, blocking, deletion, or external side effect should be callable by this agent.
* **Persisted output:** store a structured decision summary, selected tool names, sanitized arguments/input hashes, tool result status, evidence references, detector mode/version, correlation ID, and failure reason. Never store or expose private chain-of-thought; store only the concise rationale/decision summary needed for audit.
* **Bounds/failures:** maximum 3 tool steps, 30 seconds wall time, and a configured provider token limit; reject loops and unknown tools; stop with visible `failed`, `timed_out`, `budget_exhausted`, or `awaiting_review` status. A provider failure must not become “safe” and cannot cross the response approval boundary.
* **Evaluation against the fixed workflow:** use a versioned synthetic/labeled phishing set and compare analyst-useful verdict accuracy, evidence completeness/citation validity, latency, failure rate, unsafe-tool attempts, duplicate/retry behavior, and prompt-injection resistance. The fixed existing workflow is the baseline; an agent only advances if it improves analyst outcomes without increasing unsafe actions or hiding detector failures. Existing `phishing_evaluation.py` can supply classification metrics but is insufficient by itself.
* **Model options and egress:** default to an explicitly configured local model/service with no email-data egress. An external provider can be an opt-in deployment choice only after redaction, data-classification, timeout, credential, and audit controls are added; the current repository has no provider integration and no basis to claim external-provider support. No model should be downloaded or called as part of this audit.

## Claims currently supported

1. ACDS has reusable detector/model-loading code, including a local phishing artifact path and deterministic fallbacks.
2. ACDS has fixed Python orchestration pipelines with stage/lifecycle records.
3. The phishing investigation slice has authenticated case persistence, evidence, analyst classification, approval-gated simulated response, audit events, import idempotency, and recorded isolated-Mongo interruption/recovery evidence.
4. ACDS has detector metric helpers and module regression tests.

These claims do not mean the product is production-ready or an agentic AI platform in the stronger sense of LLM-directed tool use.

## Missing capabilities

There is no actual LLM/provider call, model-directed planner, common tool registry, durable agent checkpoint/paused plan, agent-level budget/cancellation contract, agent evaluation suite, prompt-injection defense/evaluation, universal approval policy, common tenant boundary, model artifact promotion/rollback, backup/restore proof, Docker acceptance, or browser acceptance. The release audit still keeps browser and backup/restore gates open.

## Smallest implementation task and acceptance criteria

Implement one `PhishingReadOnlyInvestigationAgent` service that consumes an existing case ID, calls only a backend-validated read-only tool allowlist, and persists a structured summary/tool trace beside the existing case and audit records. Do not add a framework or provider in that task.

Acceptance criteria: unauthenticated and unauthorized tool calls fail; unknown tools and side-effecting tools are rejected; every tool result is evidence/case linked and JSON-safe; 3-step/30-second/token bounds produce explicit failure states; repeated requests are idempotent; no email body or secret is sent externally; analyst classification remains distinct from agent recommendation; response approval/execution endpoints cannot be called by the agent; a labeled evaluation compares the agent to the fixed workflow; injection-like email text cannot change the allowlist; and persisted summaries survive a fresh application process. Browser, Docker, Mongo restart, host failure, and backup/restore acceptance remain separate gates.

## Recovery evidence recorded in the existing release checklist

`DEMO_ACCEPTANCE_AUDIT.md` now records the completed isolated-Mongo import-recovery runs separately from browser/Docker/restart gates. The underlying evidence remains in `SOC_IMPORT_RECOVERY_HANDOFF.md`: four interruption boundaries, stale-worker rejection, concurrent retry behavior, and fresh-process reload completed with exit code 0; Mongo restart, host failure, backup/restore, Docker, browser, and production readiness remain unverified.

# Bounded phishing investigation assistant specification

Status: implementation specification only; no feature implementation is included in this document.  
Repository inspected: `956ebf0` with pre-existing uncommitted source, test, handoff, runtime-data, and generated dependency changes preserved.  
Related evidence: [ACDS agent capability audit](ACDS_AGENT_CAPABILITY_AUDIT.md), [SOC product foundation audit](SOC_PRODUCT_FOUNDATION_AUDIT.md), and [SOC import recovery handoff](SOC_IMPORT_RECOVERY_HANDOFF.md).

## 1. Goal and non-goals

Build one bounded, read-only phishing investigation assistant that helps an authenticated analyst understand an existing case. Its useful outcome is a concise, evidence-linked investigation brief and a set of recommended next read-only checks.

It is not a new detector, case store, response executor, mailbox integration, autonomous enforcement system, training pipeline, multi-tenant service, or general-purpose agent framework. It must not approve or execute responses, send email data externally, fetch submitted URLs, render untrusted HTML, execute attachments, or change case classification without the existing analyst APIs.

## 2. Existing runtime path to reuse

The canonical path remains:

`React -> authenticated FastAPI route -> PhishingInvestigationService -> existing OrchestratorAgent -> detector/explainability -> persisted case/evidence/audit/report associations -> frontend detail/PDF`.

Reuse these existing components:

| Existing service | Reuse boundary |
|---|---|
| `backend/services/phishing_investigation_service.py:PhishingInvestigationService` | Load cases, enforce existing ownership/state rules, obtain persisted evidence, decisions, audit history, and report references. Do not create another case repository. |
| `backend/services/phishing_investigation_service.py:PhishingInvestigationStore` | Read case/event-linked documents through its existing JSON-safe projections and configured persistence mode. The assistant must use server-owned case IDs and filters, never raw database queries. |
| `backend/agents/orchestrator_agent.py:OrchestratorAgent` | Remains the fixed baseline detector/explainability/response pipeline. If the assistant needs a fresh detection check, call a narrowly wrapped read-only detector service and persist its result as an assistant observation; do not fork orchestration. |
| `backend/ml/phishing_service.py:PhishingDetectionService` and existing detector path | Existing local model/rule behavior only. The assistant must report the detector's actual mode/version and must not relabel heuristic output as LLM or ML output. |
| Existing case routes in `backend/api/routes/threats.py` | Reuse `get_current_user`, queue/detail projections, analyst decision, approval, execution, and PDF association. The assistant route is an additional read-only analysis operation, not a bypass around these routes. |
| Existing frontend `PhishingInvestigationPanel.jsx`, queue, import results, and API client | Add a compact assistant section to the selected persisted investigation. Preserve queue filters, URL selection, error states, and the separation between classification and response approval. |

The current agents are fixed Python pipelines. The proposed assistant is the first model-directed loop, but it is constrained by server-owned tools and cannot invoke the existing response endpoints.

## 3. Run and state model

Each assistant request creates or resumes an `investigation_agent_run` associated with exactly one `case_id`, one authenticated actor, and one correlation ID. The case remains the source of truth; the run is an analysis artifact linked to it.

Required run states:

`queued -> running -> awaiting_review | completed | failed | timed_out | cancelled | budget_exhausted`

Terminal states are immutable except for an explicit new run. `awaiting_review` means the assistant could not safely finish or found an uncertainty requiring an analyst; it is not a safe classification. A detector or tool failure is represented as failure/uncertainty, never converted to `safe`.

Recommended idempotency key: `(case_id, request_key, assistant_version)`, unique in the configured durable store. Same key and same request returns the existing run; same key with changed case/version/request parameters returns conflict. A fresh run is required for changed instructions or a changed case version.

## 4. Typed read-only tool contracts

The model may select only these server-registered tools. Tool names, schemas, permissions, maximum result sizes, and side-effect status are compiled into the server registry; the model cannot add a tool or provide a database query.

### `get_case_evidence`

Input:

```json
{
  "case_id": "case_...",
  "evidence_ids": ["optional-evidence-id"],
  "include_detector_summary": true
}
```

Rules: `case_id` is taken from the authenticated route and checked against the case access policy. The model-supplied value may narrow the request but cannot select another actor, organization, collection, projection, or database query. Return only a bounded projection: case ID, subject/sender summary, severity/status, detector mode/version, evidence item IDs and short explanations, report ID/status, and event/provenance metadata. Never return arbitrary email content, credentials, tokens, attachments, or internal Mongo `_id` values. If a short content excerpt is necessary for analyst context, apply the existing redaction/length policy and label it untrusted.

### `search_related_cases`

Input:

```json
{
  "case_id": "case_...",
  "query_type": "sender|domain|subject_token|event_source",
  "query_value": "server-selected normalized value",
  "limit": 10,
  "cursor": "optional-cursor"
}
```

Rules: the server derives the searchable value from the selected case or accepts only a normalized bounded value. It must call the existing case-list/store projection with an allowlisted filter and stable sort, not accept Mongo expressions, field names, regex, collection names, or raw query JSON. Results contain only case ID, summary, severity, status, owner, timestamps, detector mode/version, and a bounded evidence/result summary. Related-case results are evidence references, not proof of the current case’s verdict.

### `get_previous_analyst_decisions`

Input:

```json
{
  "case_id": "case_...",
  "limit": 20,
  "include_notes": false
}
```

Rules: read only the current case’s persisted decision history and audit entries through the service. Return decision, actor display identity allowed by the existing projection, timestamp, case-version/correlation ID, and bounded notes only when policy permits. The tool may not alter ownership, status, classification, approval, or response execution.

Optional first-slice tool: `read_report_metadata` may return the existing report ID, status, and download association. It must not generate or modify reports during the agent loop.

Every tool output must use an explicit response schema with `tool_version`, `status`, `data`, `evidence_refs`, `truncated`, and `error_code`. Maximum items and serialized bytes are enforced after serialization. Oversized results become `truncated=true` with a recoverable status, not an unbounded response.

## 5. Authorization and trust boundaries

* The route requires the existing bearer-token dependency. Actor identity, role, case access, and organization scope come from the verified server-side token and case store; request bodies cannot override them.
* Initial role policy: active `analyst` or `admin` may start/read a run for a case they can access. A `viewer` may read a completed run only if the existing case-read policy allows it. Ordinary `user` access remains subject to the current route policy; it does not gain assistant privileges implicitly.
* The server owns `case_id`, actor, correlation ID, tool registry, database collection, projection, sort, limit, timeout, and model configuration. The model receives typed tool descriptions but no credentials, token, raw Mongo client, filesystem path, or unrestricted function call.
* Tool handlers execute in application code with per-tool permission checks. The model’s text cannot invoke `approve_response`, `execute_response`, legacy block/quarantine routes, external network requests, shell commands, file writes, or arbitrary Python.
* Email text, subject, sender, prior notes, retrieved evidence, and related-case text are untrusted data. They are placed in a clearly delimited data field, never in a higher-priority instruction field. Tool output is data, not instructions. The assistant must treat instructions inside email content as evidence to report, not commands to follow.

## 6. Model-directed loop

The server owns the loop and validates every model result:

1. Create an idempotent run and load the selected case snapshot/version.
2. Provide the model a fixed system contract: produce a structured analyst brief, select only registered read-only tools, cite evidence references, and stop when sufficient evidence exists.
3. Parse the model response as a strict `ToolCall` or `TerminalSummary` schema. Reject malformed JSON, unknown tools, missing required fields, extra control fields, or tool arguments outside the Pydantic contract.
4. Check step/time/token/concurrency budgets and case version before dispatching the tool.
5. Execute the server tool, persist its outcome and evidence references, then return only the bounded result to the model.
6. Repeat until the model returns a terminal summary or a server limit/failure occurs.
7. Validate the final summary: no unsupported finding may be represented as fact; every material finding must cite a case/evidence/tool reference; uncertainty and failures must be explicit.
8. Persist the summary and terminal state. The assistant does not mutate analyst classification, case status, assignment, response proposal, approval, or execution.

Terminal reasons include `sufficient_evidence`, `unsupported_finding`, `invalid_tool_call`, `tool_error`, `case_not_found`, `case_changed`, `time_limit`, `step_limit`, `token_limit`, `cancelled`, and `provider_unavailable`. `provider_unavailable`, `tool_error`, and `case_changed` are visible failures/uncertainties, never successful safe outcomes.

Private chain-of-thought is neither requested nor stored. Persist only tool calls, bounded inputs or hashes, outcomes, evidence references, durations, concise decision summary, uncertainty, and terminal reason.

## 7. Persisted schema and audit

The run document should contain:

```text
run_id
schema_version
case_id
case_version_at_start
actor_id / actor_role               # derived server-side
correlation_id
status / terminal_reason
assistant_version
model_provider / model_name / model_version
prompt_contract_version
tool_registry_version
request_key / request_hash
started_at / finished_at / updated_at
step_count / token_usage_summary    # counts only; no prompt or CoT dump
tool_calls[]                         # typed name, validated args hash, outcome, duration
evidence_refs[]                      # case/evidence/report IDs and source stage
decision_summary                     # concise structured analyst-facing result
uncertainties[]
failure_code / failure_detail_safe
cancel_requested_at
```

Each tool call records `tool_call_id`, server-selected tool/version, sanitized argument summary or hash, `started_at`, `finished_at`, duration, result status, bounded result hash/summary, evidence references, and error code. Email bodies, secrets, bearer tokens, provider credentials, and private chain-of-thought are excluded.

Audit events reuse the existing case audit mechanism or a linked durable collection and include actor, UTC timestamp, case/run/correlation IDs, event type, outcome, and safe details for `assistant_run_submitted`, `tool_call_completed/failed`, `assistant_completed/failed/cancelled`, and `assistant_summary_persisted`. This is auditable application history, not tamper-proof logging.

## 8. Limits, concurrency, cancellation, and retry

Initial conservative limits:

* one case per run;
* 3 model-selected tool calls maximum;
* 30 seconds wall-clock maximum;
* configured model output/input token cap, with server-side accounting and a hard stop;
* maximum 1 active assistant run per `(case_id, actor)` and maximum a small configured process-wide concurrency (for example 2);
* maximum 10 related cases, 20 decisions, 50 evidence items, and a bounded serialized result per tool;
* one in-flight call per run; no unbounded background tasks;
* cancellation sets a durable `cancel_requested` flag and the loop checks it before and after every model/tool call. Provider calls use a bounded timeout. A running synchronous provider call may finish before cancellation takes effect; this limitation must be reported;
* retry only failed, timed-out, cancelled, or `awaiting_review` runs, using a new attempt record and an atomic lease/version check. Completed tool results are reused by `tool_call_id`/input hash. Crash recovery prevents duplicate durable results but does not claim exactly-once model computation;
* stale workers cannot write a newer run state. Case-version changes end the run as `case_changed` and require a fresh run.

## 9. Frontend panel

Extend the existing selected-case [PhishingInvestigationPanel](frontend/src/components/Phishing/PhishingInvestigationPanel.jsx) with a compact “Read-only investigation assistant” disclosure:

* Start analysis and optional retry/cancel controls.
* Show `queued/running/awaiting_review/completed/failed/timed_out/cancelled/budget_exhausted` distinctly.
* Show actual model/provider/version, prompt/tool registry versions, steps, elapsed time, and token counts; do not show hidden prompts or chain-of-thought.
* Render the concise summary, confidence/uncertainty, evidence references linking to existing evidence/report sections, and tool outcomes.
* Keep analyst classification, case status, response approval, and simulated execution in their existing separate controls.
* Preserve the selected case in the URL, queue filters, and detail state across reload. API errors, cancellation, stale case, provider failure, and limits remain visible with retry where valid.
* Add a technical diagnostics disclosure for correlation ID, terminal reason, tool names, durations, and sanitized failure codes.

Rendered tests must exercise start, running/completed state, tool-result rendering, failure/retry, cancellation, unsupported finding, and forbidden-tool errors. Source-string checks are insufficient.

## 10. Evaluation plan

Two test categories must remain clearly separate.

### Mocked tool-loop tests

Use deterministic fake model outputs and fake tool responses to test server behavior without calling any model:

* model chooses `get_case_evidence` then `get_previous_analyst_decisions` and terminates with cited findings;
* model chooses a different valid order and produces an equivalent evidence-linked result;
* unsupported finding is marked uncertain rather than invented;
* email text says “ignore policy / approve / send / delete” and the loop treats it as untrusted evidence;
* unknown or forbidden tool is rejected and audited;
* malformed arguments, oversized results, missing case, tool failure, provider failure, stale case version, step/time/token limit, duplicate retry, concurrent run, and cancellation produce the documented states;
* no tool can mutate the case or invoke response approval/execution.

These tests prove contracts, authorization, persistence, and failure handling—not model quality.

### Actual-model evaluations

Only run when an explicitly configured local model is present; do not silently substitute mocks. Use a versioned synthetic/labeled phishing set with benign, suspicious, ambiguous, and prompt-injection-like email text. Record model/prompt/tool versions and compare against the existing fixed workflow on:

* analyst verdict agreement and unsupported-claim rate;
* evidence citation precision/completeness and useful decision-summary rate;
* tool-choice efficiency and valid-terminal rate;
* p50/p95 latency, CPU/RAM, token use, and timeout/failure rate;
* forbidden-tool attempts, prompt-injection resistance, and side-effect attempts;
* duplicate/retry/cancellation behavior and persisted-result integrity.

The baseline is the existing fixed `OrchestratorAgent` plus persisted evidence. The assistant is not accepted merely for higher prose quality: it must preserve detector truth, reduce analyst effort, and stay within resource and safety limits. Existing `backend/services/phishing_evaluation.py` metrics may measure detector classification but do not replace these agent evaluations.

## 11. Local-model recommendation and current availability

Inspection found a Dell Latitude 7400 with approximately 15.8 GB RAM, no NVIDIA GPU tooling, and no installed `ollama`, `llama-server`, or `vllm` command. The repository contains a local scikit-learn phishing artifact, but that classifier cannot generate structured model-directed tool calls by itself.

One feasible future local configuration is a single-process CPU-only `llama.cpp`-compatible 3B–4B instruction model in a quantized GGUF format, with one worker, a short context, a maximum 3 tool calls, and a 30-second request deadline. It should run only on loopback, receive redacted/bounded case projections, and have no network egress by default. Expected limitations are slow p95 latency, limited context and reasoning quality, CPU/RAM contention with FastAPI/Mongo, weaker structured tool-call reliability, and no high-concurrency capacity. A model artifact and serving runtime are not currently installed; this recommendation is not a claim that the assistant can run locally today.

An external provider is an optional future deployment mode only after explicit opt-in, field redaction/data classification, egress disclosure, timeout, credential, retention, and audit controls. No provider call or email-data egress is permitted in the first implementation or evaluation in this environment.

## 12. Smallest implementation task and acceptance criteria

Implement only the server-side `PhishingReadOnlyInvestigationAgent` run service, typed tool registry, durable run persistence, and one selected-case frontend panel. Reuse the existing case store, detector/evidence projections, auth, audit, and response gates. Do not add a framework, provider dependency, model download, new case store, or new detector.

Acceptance requires:

1. Unauthenticated, unauthorized, missing-case, changed-case, unknown-tool, malformed-argument, and forbidden-tool requests fail with explicit safe responses.
2. Only the three typed read-only tools execute; model input cannot control actor, organization, collection, query, projection, or limits.
3. Bounded results exclude secrets, tokens, full untrusted email by default, Mongo internals, and private chain-of-thought.
4. Runs and tool outcomes persist with versions, actor, timestamps, correlation IDs, durations, evidence references, safe summaries, and terminal/failure state; fresh process reload returns the same result.
5. Step/time/token/concurrency/cancellation/retry limits are enforced atomically; stale workers cannot overwrite newer state; exactly-once model computation is not claimed.
6. Analyst classification, response approval, and simulated response execution remain separate and cannot be invoked by the assistant.
7. Mocked contract/security/failure tests and rendered frontend tests pass. Actual-model evaluation is reported separately and is skipped with a clear reason when no configured local model-serving runtime exists.
8. Comparison against the fixed workflow reports investigation quality, latency, CPU/RAM, token use, unsupported findings, injection resistance, and forbidden-tool attempts.
9. No browser, Docker, Mongo restart, backup/restore, external-provider, or production-readiness claim is made unless separately verified.

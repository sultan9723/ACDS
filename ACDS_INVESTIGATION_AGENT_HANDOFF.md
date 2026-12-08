# Bounded phishing investigation assistant handoff

Date: 2026-11-03  
Scope: implemented locally on the current branch; no pushes, deployment, model installation/download, external provider call, Docker command, browser automation, application restart, Mongo restart, or runtime-data cleanup was performed.

## Implementation status

Implemented the smallest bounded assistant from `ACDS_INVESTIGATION_AGENT_SPEC.md`:

* `backend/services/phishing_investigation_agent.py` provides a provider-neutral, model-directed loop with strict Pydantic contracts for `get_case_evidence`, `search_related_cases`, and `get_previous_analyst_decisions`.
* `backend/services/phishing_agent_store.py` persists assistant runs through the existing `PhishingInvestigationStore` Mongo/local persistence boundary. It is not a second case store.
* `backend/api/routes/threats.py` adds authenticated start, status, and cancellation routes. Actor identity comes from `get_current_user`; the request cannot set identity, collection, query, or limits.
* `frontend/src/utils/api.js` and `frontend/src/components/Phishing/PhishingInvestigationPanel.jsx` add a compact disclosure with start, status, cancel, reload, concise summary, failure state, and technical trace. It explicitly says the assistant cannot classify, approve, or execute responses.
* The loop has explicit provider-unavailable, malformed output, forbidden/unknown tool, invalid argument, unknown evidence reference, tool/provider error, step, token, time, cancellation, and stale-worker states. Evidence references are validated against server-returned references.
* The provider adapter supports the legacy ACDS loopback JSON provider and an explicitly selected Ollama provider. Ollama uses native tool calling; its terminal message content is parsed as the existing ACDS terminal JSON contract. With no endpoint/model it returns `provider_unavailable`; it does not fabricate findings or run a scripted workflow.
* Runs persist assistant/model/prompt/tool versions, actor, case/version, correlation ID, request key/hash, status, terminal reason, token counters, tool outcomes/hashes, evidence references, summary, uncertainty, and safe failure fields. No private chain-of-thought, bearer token, secret, attachment, or full email body is stored in the run.
* Response approval/execution, classification, assignment, and case state remain outside the assistant tool registry.

Existing phishing, malware, ransomware, and credential workflows were not replaced. Existing uncommitted changes, runtime data, reports, and generated dependencies were preserved.

## Exact verification commands and results

Commands were run from `C:\ACDS` unless a frontend working directory is shown.

| Command | Result |
|---|---|
| `pytest -q backend/tests/test_phishing_investigation_agent.py backend/tests/test_phishing_investigation_agent_limits.py` with `$env:PYTHONPATH='backend'` | **15 passed, 1 warning**, 3.68s. Includes deterministic Ollama protocol fixtures; no model was called. |
| Secure in-memory authenticated Mongo setup followed by `pytest -q backend/tests/integration/test_phishing_agent_mongo_acceptance.py` with `$env:PYTHONPATH='backend'` | **1 passed, 1 warning**, 3.86s; shell duration 6.92s; exit code 0. Fresh `acds_acceptance_<guid>` database; credentials and URI were not printed. |
| `$env:PYTHONPATH='backend'; pytest -q backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_phishing_investigation_slice.py` | **36 passed, 6 warnings**, 8.60s. |
| `node --test tests/*.cjs` from `C:\ACDS\frontend` | **18 passed, 0 failed**, 1.53s. Includes assistant panel checks and existing module/UI regressions. |
| `npm run lint` from `C:\ACDS\frontend` | **Passed with zero findings.** |
| `npm run build` from `C:\ACDS\frontend` | **Passed.** Vite built successfully; existing Browserslist and chunk-size warnings remain. |
| `git diff --check -- ...` for changed assistant/API/frontend files | **Passed**; Git reported only an existing LF/CRLF normalization warning for `frontend/src/utils/api.js`. |
| `python -m py_compile` on assistant services, routes, and assistant tests | **Passed.** |
| `$env:PYTHONPATH='backend'; python -m pytest -q backend/tests/test_phishing_investigation_agent.py backend/tests/test_phishing_investigation_agent_limits.py backend/tests/test_phishing_investigation_agent_actual_model.py backend/tests/test_phishing_investigation_agent_evaluation.py backend/tests/test_phishing_investigation_agent_api.py backend/tests/test_malware_demo.py backend/tests/test_ransomware_demo.py backend/tests/test_credential_stuffing_demo.py backend/tests/test_phishing_investigation_slice.py` | **53 passed, 12 skipped, 6 warnings**, 11.02s. Actual-model tests were skipped; no inference endpoint was called. |

The backend regression command was first attempted without `PYTHONPATH` and failed collection with `ModuleNotFoundError: api`; rerunning with the repository’s existing `PYTHONPATH=backend` convention passed. No source change was made for that environment issue.

## Actual-model and persistence evidence

Actual-model validation is **unverified**. The machine has no configured
`PHISHING_AGENT_INFERENCE_URL`, `PHISHING_AGENT_PROVIDER=ollama`,
`PHISHING_AGENT_OLLAMA_URL`, or `PHISHING_AGENT_OLLAMA_MODEL`; `ollama`,
`llama-server`, and `vllm` were unavailable in the prior local inspection.
The two opt-in harness files cover benign, suspicious, ambiguous,
malicious-email-instruction, forbidden-tool, and limit scenarios, but their
real-provider cases are skipped without an explicit loopback endpoint.
Mocked providers do not establish model judgment or prompt-injection
resistance.

Before the run below, Mongo persistence/reload was **unverified for the assistant**. The isolated test refuses `acds`, uses a unique collection/database supplied through the existing acceptance variables, and never deletes records. Existing phishing import-recovery Mongo evidence remains recorded separately in `SOC_IMPORT_RECOVERY_HANDOFF.md`; that is not assistant-run acceptance.

### Assistant Mongo acceptance completed

On 2026-11-04 the opt-in assistant acceptance test was run against a new
authenticated local Mongo database named `acds_acceptance_<guid>`. The
database name was generated in memory and was not `acds`; the existing
`.env` values `MONGO_INITDB_ROOT_USERNAME` and
`MONGO_INITDB_ROOT_PASSWORD` were read in memory to construct an
`authSource=admin` URI. Neither the credentials nor the URI were printed or
written to a file. A preflight `listCollections` command succeeded before
pytest. The test uses unique case/run collections and does not delete data.

Sanitized command shape:

```powershell
$vals = @{}
Get-Content .env | ForEach-Object {
  if ($_ -match '^\s*([^#=]+?)\s*=\s*(.*)\s*$') {
    $vals[$matches[1].Trim()] = $matches[2].Trim().Trim('"').Trim("'")
  }
}
$db = 'acds_acceptance_' + [guid]::NewGuid().ToString('N')
$uri = "mongodb://$([uri]::EscapeDataString($vals['MONGO_INITDB_ROOT_USERNAME'])):$([uri]::EscapeDataString($vals['MONGO_INITDB_ROOT_PASSWORD']))@localhost:27017/?authSource=admin"
$env:ACDS_MONGO_ACCEPTANCE = '1'
$env:ACDS_MONGO_TEST_URI = $uri
$env:ACDS_MONGO_TEST_DB = $db
$env:PYTHONPATH = 'backend'
python -m pytest -q backend/tests/integration/test_phishing_agent_mongo_acceptance.py
```

The assistant fixture safety guard was also aligned with the earlier
successful acceptance fixture: it now loads the configured application
database/URI when available and refuses a matching application target in
addition to refusing `acds`. This is a test-safety correction only.

Observed evidence after that correction: authenticated isolated-Mongo
preflight `ok`; pytest `1 passed, 1 warning in 3.86s`; shell duration 6.92s;
exit code 0. The test
creates and reloads the run through a fresh service/store instance and
verifies persisted evidence and tool calls. This is Mongo persistence and
service-instance reload evidence, not a Mongo restart, host-failure, backup
/restore, or crash-recovery test.

The deterministic local tests do verify local persistence reload, actor/role checks, forbidden tools, malformed outputs, unknown evidence references, token/step bounds, durable cancellation flags, concurrent active-run recovery, stale-worker guarded updates, and the no-content projection. They do not prove Mongo concurrency, process crash recovery, model quality, or provider behavior.

## Configuration for the explicitly opt-in local model

Set `PHISHING_AGENT_INFERENCE_URL` only to an HTTP loopback JSON endpoint implementing the provider contract used by `LocalInferenceProvider`. Optionally set `PHISHING_AGENT_MODEL_VERSION` for recorded metadata. The endpoint must return a JSON object of either:

The request sent by the adapter is also ACDS-specific: a JSON object with
`system_contract`, a bounded projected `case`, the registered `tools` list,
and a `history` list containing prior tool calls/results. It is not an
OpenAI Chat Completions request and does not contain an OpenAI `messages`,
`tools`, or `model` envelope. The provider response is parsed as one of the
two top-level contracts below; a native tool-call response nested inside
`message.tool_calls` is not accepted by this adapter.

```json
{"type":"tool_call","tool":"get_case_evidence","arguments":{},"usage":{"input_tokens":10,"output_tokens":8}}
```

or:

```json
{"type":"terminal","status":"completed","summary":"...","findings":[],"evidence_refs":["case:case-id"],"uncertainties":[]}
```

The current environment has no usable endpoint. The official Windows
installer was attempted but failed with exit code 5 during installation;
`ollama` remained unavailable and the model was not downloaded. The adapter
rejects non-loopback URLs, disables proxy routing, rejects redirects, and no
external provider configuration is supported by this implementation.

### Exact local setup recommendation (not installed or evaluated)

Machine inspection on 2026-11-04 found approximately 15.8 GB RAM and 8
logical CPUs; `ollama`, `llama-server`, and `vllm` were not installed. A
feasible first local configuration is Ollama with the exact model tag
`qwen2.5:3b-instruct` (Q4_K_M, approximately 1.9 GB in Ollama's catalog).
The model is under the Qwen license/research license agreement, not Apache
2.0 for this 3B tag. The official catalog identifies the 3B model and size
at [Ollama's model page](https://ollama.com/library/qwen2.5:3b-instruct) and
[tag listing](https://ollama.com/library/qwen2.5/tags). The corresponding
official GGUF listing reports Q4_K_M at about 2.1 GB and identifies the
license at [Qwen's GGUF repository](https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF).

Expected local use is CPU-constrained on this 8-core host: reserve roughly
4-6 GB of RAM for the quantized model plus runtime/context overhead, expect
interactive latency to be materially slower than GPU inference, and keep
the assistant's existing 30-second/3-step/1,000-output-token limits. These
are planning estimates, not a measured run on this machine.

The implemented `OllamaInferenceProvider` chooses **native tool calling**;
it does not mix Ollama schema-constrained JSON with tool calls. The ACDS
request is translated to Ollama `/api/chat` with `model`, `messages`,
`tools`, `stream:false`, and temperature 0. Tool schemas are generated from
the server-side Pydantic contracts. An Ollama `message.tool_calls` response
becomes one ACDS `tool_call`; multiple calls, malformed arguments, or other
malformed envelopes are rejected by the provider/ACDS validation path. A
terminal response must put JSON matching the existing ACDS terminal contract
in `message.content`; the existing loop validates findings and evidence
references. Ollama's own structured-output `format` option is intentionally
not used, so the protocols remain explicit. See
[Ollama structured outputs](https://ollama.com/blog/structured-outputs) and
[Ollama tool support](https://ollama.com/blog/tool-support).

The legacy `LocalInferenceProvider` remains separate and continues to accept
only the ACDS top-level response contract. Do not point it at Ollama's
`/api/chat` endpoint.
The uninstalled setup command sequence is
based on Ollama's official Windows download page
([Windows download](https://ollama.com/download/windows)); no repository
README was used for these instructions:

```powershell
# Install/runtime setup (not run during this task)
irm https://ollama.com/install.ps1 | iex
ollama pull qwen2.5:3b-instruct
ollama serve

# Verify runtime/model without sending ACDS case data
Invoke-RestMethod http://127.0.0.1:11434/api/tags

# Configure the explicit Ollama provider
$env:PHISHING_AGENT_PROVIDER = 'ollama'
$env:PHISHING_AGENT_OLLAMA_URL = 'http://127.0.0.1:11434/api/chat'
$env:PHISHING_AGENT_OLLAMA_MODEL = 'qwen2.5:3b-instruct'

# Stop/remove
ollama stop qwen2.5:3b-instruct
ollama rm qwen2.5:3b-instruct
winget uninstall Ollama.Ollama
```

On the host, `127.0.0.1` is the correct address for a host-running
bridge. In a container, `127.0.0.1` refers to the backend container and the
current loopback-only validation rejects `host.docker.internal`; therefore
container-to-host inference is not supported by this adapter as written.
No secrets are required by the adapter. The only application variables are
`PHISHING_AGENT_INFERENCE_URL` and optional
`PHISHING_AGENT_MODEL_VERSION`; the endpoint must remain local.

Actual-model evaluation remains **unverified**: no runtime/model was
installed, no model was downloaded, no external or local inference endpoint
was called, and the evaluation harness remains skipped until an explicitly
configured loopback endpoint speaks the ACDS contract.

### First actual-model acceptance attempt

The host-side topology was selected because the normal backend is in Docker
while the provider accepts only loopback endpoints. No Docker application
integration claim was made. Official documentation confirms the exact
`qwen2.5:3b-instruct` tag exists, with catalog digest prefix
`357c53fb659c`, approximately 1.9 GB, Q4_K_M, and the Qwen license. The
official Ollama tool-calling documentation lists Qwen2.5 as a tool-capable
model and shows the native `/api/chat` `tools`/`message.tool_calls` shape.

Commands and results:

```powershell
irm https://ollama.com/install.ps1 | iex
# installer downloaded; installation failed with exit code 5
ollama --version
# command unavailable after failed installation

$env:PYTHONPATH = 'backend'
python -m pytest -q backend/tests/test_phishing_investigation_agent_actual_model.py backend/tests/test_phishing_investigation_agent_evaluation.py
# 12 skipped, 1 warning in 15.01s
```

The evaluation harness now selects `OllamaInferenceProvider` when
`PHISHING_AGENT_PROVIDER=ollama` and requires both explicit Ollama variables;
otherwise it retains the legacy provider path. No fixtures were substituted
and no assertions were weakened. Since installation failed, there are no
real tool choices, evidence references, terminal outcomes, latency, token,
or resource measurements to report. The 12 scenarios remain unverified.

## Remaining acceptance gates

* The assistant Mongo persistence/reload acceptance test is now complete for the isolated authenticated database described above. Repeat it with a new database for another environment; do not use `acds`.
* Provide a local loopback inference service and run the actual-model evaluation harness. Report model/provider/version, evidence citation quality, forbidden-tool attempts, prompt-injection behavior, latency, CPU/RAM, token usage, failures, and comparison with the fixed workflow.
* Verify browser click-through against a running local application if separately authorized. Browser acceptance remains unverified and was not retried.
* Verify Mongo restart, host failure, backup/restore, and crash recovery separately. Current run persistence prevents stale-worker writes and records durable terminal states, but exactly-once model computation across crashes is not claimed.
* Review the existing warning about the persisted phishing model’s scikit-learn version mismatch before relying on the artifact operationally.
* This is not a production-readiness or enterprise-agent acceptance claim. No response enforcement, external delivery, arbitrary URL, filesystem, shell, or unrestricted database tool is available through the assistant.

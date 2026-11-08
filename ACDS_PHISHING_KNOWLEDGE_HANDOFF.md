# Approved phishing knowledge slice handoff

## Implemented boundary

This change adds one versioned synthetic phishing runbook to the existing
single-organization investigation assistant. It does not add retrieval
embeddings, arbitrary document search, a second agent, response tools, or an
external model dependency.

Migration 013 stores stable runbook ID
synthetic-phishing-account-verification, version 1, source type synthetic,
system owner, approved state, review date 2027-05-09, phishing applicability,
and three bounded guidance steps. Its content is inert and contains no customer
data.

Analysts and administrators may create bounded drafts through the authenticated
threat API. Only an administrator may publish. Actor, version, and approval
state come from the server and authenticated token; request bodies cannot set
them. Published content has no edit endpoint. A replacement is a new version;
publishing it retires only older approved lifecycle states while preserving the
old content for historical resolution.

## Assistant behavior

The existing agent registry now has one additional typed read-only tool:
lookup_phishing_runbook. The model cannot choose a runbook ID, version, role,
database query, or case scope. The server loads the current case and returns at
most the highest approved version whose phishing case type, severity, and
detector status apply. Drafts, retired versions, low-severity out-of-scope
cases, and missing matches return no guidance.

Case evidence references and guidance references are separate. Runbook
references use runbook:<stable-id>:v<version>. Each successful lookup persists
the exact ID, version, and reference on the assistant run and its tool trace.
A terminal response may cite only guidance references returned to that run;
otherwise the run ends awaiting_review with unknown_knowledge_reference.

Authorized historical resolution is run-bound: the API first verifies access
to the assistant run and then verifies that the requested ID/version appears in
that run's persisted citations. A retired older version remains resolvable, but
an uncited version returns 404.

## Persistence and recovery

The phishing_knowledge_runbooks collection has a unique runbook-ID/version
index and a bounded current-version lookup index. The existing backup manifest
now includes this collection. The restore drill verifies both the restored
record and the assistant run citation from a fresh service process. Active
assistant runs remain abandoned after restore, and historical response approval
still requires fresh approval as before.

The publish sequence promotes the requested draft before retiring lower
versions. An interruption can therefore leave an older approved record, but
cannot remove all current guidance before the replacement is durable. Lookup is
deterministic by highest applicable version. Cross-process publication was not
stress-tested in this slice; the unique ID/version index prevents duplicate
versions, but publication is not represented as a multi-document transaction.

## Verification evidence

Scripted provider and API command:

    $env:PYTHONPATH='backend;.'
    C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe -m pytest -q -rs --tb=short backend\tests\test_phishing_knowledge_slice.py backend\tests\test_phishing_investigation_agent.py backend\tests\test_phishing_investigation_agent_api.py backend\tests\test_phishing_investigation_agent_limits.py backend\tests\test_phishing_security_acceptance.py

Final result after publication-order hardening: 31 passed, 1 existing FastAPI
deprecation warning, in 9.60 seconds; command wrapper exit 0 in 11.35 seconds.

Authenticated isolated Mongo command:

    C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe test_cases\run_pilot_closeout.py --seconds 180 -- -m pytest -q -rs --tb=short backend\tests\integration\test_phishing_backup_restore_mongo_acceptance.py

Final result after publication-order hardening and durable version-replacement
coverage: 5 passed in 43.78 seconds; bounded wrapper exit 0 in 45.36 seconds.
It used a fresh authenticated acds_acceptance_* database, never acds, and did
not print credentials. The Mongo path created/published version 2, selected it
as current, and still resolved retired version 1.

Frontend commands:

    node --test tests\phishing-investigation-agent-ui.test.cjs
    node --test tests\phishing-knowledge-citation-ui.test.cjs
    npm run lint
    npm run build

Results: 2 existing assistant-panel checks passed, and the separate scoped
knowledge-citation check passed; lint passed with zero warnings; production
build passed in 10.52 seconds. Vite reported the existing large-chunk advisory
and stale Browserslist-data notice.

These are deterministic fake-provider/tool-contract tests, API tests, source
UI checks, and authenticated Mongo persistence tests. They do not establish
actual-model tool judgment, prompt-injection resistance, browser acceptance,
Docker acceptance, or customer detection effectiveness. No local or external
model was called; actual-model behavior remains unverified.

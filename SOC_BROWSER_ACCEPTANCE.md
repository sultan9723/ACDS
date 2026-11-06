# SOC browser acceptance

Date: 2026-11-03
Target: `http://127.0.0.1:5173`

## Overall result

**BLOCKED**. No browser click-through was performed.

The requested local URL was checked read-only from `C:\ACDS`:

```text
Invoke-WebRequest -Uri http://127.0.0.1:5173 -UseBasicParsing -TimeoutSec 5
=> sanitized result: WebException; no HTTP status was available
```

The browser-control helper was initialized twice, including one reset/retry:

```text
await cua.getState()
=> helper exited: windows sandbox failed: helper_sandbox_lock_failed (permission denied)
```

No deployment, application restart, Mongo restart, code edit, credential entry, token capture, or runtime-data mutation was performed. No password or authorization header was exposed.

## Check results

| Check | Result | Evidence / limitation |
|---|---|---|
| Access local app | BLOCKED | Local URL did not return an HTTP status; browser helper unavailable. |
| Login | BLOCKED | No login screen was reachable; credentials were not requested or entered. |
| Open investigation queue | BLOCKED | No browser surface. |
| Import synthetic valid JSON batch | BLOCKED | No upload or submit occurred. |
| Preview, counts, results, matching links | BLOCKED | No rendered UI available. |
| Repeat import / duplicate handling | BLOCKED | Not exercised. |
| Changed content / same-identity conflict | BLOCKED | Not exercised. |
| Case filters and selection | BLOCKED | Not exercised. |
| Assignment to eligible analyst | BLOCKED | Not exercised. |
| Analyst classification | BLOCKED | Not exercised. |
| Classification versus approval separation | BLOCKED | Not exercised. |
| Simulated approval and execution | BLOCKED | No response action was submitted. |
| Refresh persisted evidence/assignment/decisions/audit | BLOCKED | No browser session. |
| Matching PDF open/download | BLOCKED | No browser session or download. |
| Failed network requests | BLOCKED | Browser network tooling was unavailable. |
| Browser console errors | BLOCKED | Browser console tooling was unavailable. |
| Screenshots | BLOCKED | No screenshot was available because the browser helper could not initialize. |

## Exact manual acceptance steps when runtime and browser control are available

1. Open `http://127.0.0.1:5173` and enter credentials manually; do not share them in chat.
2. Open the Phishing/SOC investigation queue.
3. Import a synthetic JSON batch using a clearly marked import ID such as `browser-acceptance-20261103-01`; use only metadata/text and no real addresses or secrets.
4. Confirm preview valid/invalid counts, completed/duplicate/conflict/failed outcomes, and links to investigations.
5. Repeat the exact batch and confirm duplicate/idempotent handling without a second case.
6. Submit changed content under the same import identity and confirm a visible conflict response.
7. Filter the queue, open the selected case, assign it to an eligible analyst, and record the assignment result.
8. Record an analyst classification and confirm it is distinct from response approval.
9. Approve and execute only the simulated response; confirm the UI labels it simulated/recommended and not enforcement.
10. Refresh the case and verify persisted evidence, owner, status, classification, approval, execution history, and audit events.
11. Open/download the case-associated PDF and verify its case/report identity.
12. Inspect browser console and network panels for failed requests, recording only sanitized method/path/status/error data. Never copy authorization headers, cookies, tokens, passwords, or full email bodies.

## Defects and follow-up

No product defect was diagnosed because the application was not reachable and the browser helper was unavailable. The blockers are environment/runtime availability and browser automation initialization, not a verified application behavior.

Browser acceptance, Docker/runtime verification, restart recovery, and production readiness remain unverified.

## Browser-observed submission failure investigation — 2026-11-04

The host probes confirmed the frontend and backend were reachable, so the
reported submission failure was reproduced without browser automation using
the same local service endpoint and a newly signed local diagnostic admin
request. The synthetic payload contained no customer data, credentials, or
tokens in recorded output.

| Check | Result | Evidence |
|---|---|---|
| `POST /api/v1/threats/investigations` | **FAIL** | HTTP 503, sanitized detail: `Durable phishing investigation write failed` |
| Partial persistence from failed request | **PASS: none found** | Application `phishing_investigations` count was 1; the sole record was the separately created synthetic host diagnostic, not the live request identity. No failed-request case was printed or removed. |
| Authenticated Mongo connectivity | **PASS** | Authenticated ping succeeded against the local service; database health reported connected. Credentials/URI were not printed. |
| Backup-quiescence lock | **PASS: not blocking** | Read-only control lookup reported `absent`. No lock was removed. |
| Current named investigation indexes | **PASS** | Read-only index listing contained `investigation_case_id`, `investigation_event_id`, and `investigation_updated_at`. |
| Current source write path in isolated Mongo | **PASS** | `test_mongo_write_reuses_migration_named_indexes` passed against a unique authenticated `acds_acceptance_<guid>` database. |

The live backend process is Docker-backed (`com.docker.backend`/WSL relay
owns port 8000), while the frontend is the host Vite process. This was
process inspection only; no Docker restart or command that changes services
was performed. The live `/openapi.json` does not expose the current import
routes, whereas the current source and frontend call them. The host-side
current service, using the authenticated application Mongo connection,
successfully completed the same canonical write path. Together these facts
identify a stale backend process/image as the demonstrated runtime cause:
the running backend has not loaded the current source that uses the migration
index names. Its API-level exception is `PersistenceUnavailable`; its raw
inner Mongo traceback was not accessible because the Docker CLI/log channel
was unresponsive, so no more specific Mongo exception is claimed.

The current source already contains the demonstrated index-name fix: it
creates `investigation_case_id`, `investigation_event_id`, and the credential
episode index using explicit migration-compatible names. The focused isolated
regression protects this behavior against the prior generated-name conflict.

### Required runtime action before retest

An operator must load the current backend source/image through the existing
startup procedure, then re-run the browser submission. This may require the
normal backend image rebuild/restart; it was not performed here. Until that
occurs and the browser request returns success, submission remains **FAIL** and
the downstream browser steps remain **BLOCKED**, not passed.

## Operator walkthrough addendum — 2026-11-04

The application availability probe succeeded read-only:

```text
http://127.0.0.1:5173 => HTTP 200
http://127.0.0.1:8000/health => HTTP 200
```

Native Chrome was present, but the browser-control binding stopped before
navigation because it could not determine the current Chrome URL with enough
confidence to enforce its safety policy. No page was opened, no credentials
were entered, and no browser action was attempted after that error. The
walkthrough below is therefore **manual and unverified**, not an agent-observed
pass.

### Short four-module manual checklist

Use only a synthetic account and synthetic records. Record PASS/FAIL and a
screenshot for each numbered item; never capture passwords, tokens, cookies,
authorization headers, or full email content.

1. Open `http://127.0.0.1:5173`, log in manually, and confirm the protected
   dashboard loads. Open each sidebar route: `/dashboard/phishing`,
   `/dashboard/credential-stuffing`, `/dashboard/ransomware`, and
   `/dashboard/malware`.
2. Phishing: open the investigation queue, paste a valid metadata/text-only
   JSON email batch with a unique synthetic `import_id`, confirm preview counts,
   import results, case link, evidence, detector mode, and visible failure
   states. Repeat it for duplicate handling, then change content under the same
   identity and confirm a conflict.
3. Credential stuffing: import the synthetic login-event sequence from the
   module’s import control. Confirm event-time evidence, failed-login window,
   rule-based mode, case selection, and that failed-login patterns are not
   presented as confirmed compromise.
4. Ransomware: use the inert telemetry import or ordinary/suspicious scenario
   selector. Confirm observed behavior, actual heuristic/model mode, and that
   no file is read, command is executed, or host action is enforced.
5. Malware: use the inert metadata/behavior import or scenario selector.
   Confirm ordinary, suspicious, and failed/insufficient-analysis states,
   actual detector mode, evidence, and no infection/enforcement claim.
6. For one selected case in each module, assign an eligible analyst, record a
   classification, then verify classification is separate from response
   approval. Approve and record only the simulated response; confirm wording
   says simulated/recommended/logged and not enforced or delivered.
7. Refresh the page and reopen the selected case from its queue/deep link.
   Confirm persisted evidence, owner, decision, approval, execution history,
   audit entries, and the same case ID. Change selection and verify the detail
   panel and PDF never show the prior case’s evidence.
8. Generate/download the matching PDF for each module where the control is
   present. Visually inspect case/run/source identity, evidence, detector mode,
   analyst decision, response status, wording, wrapping, pagination, and
   absence of other investigation content.
9. In browser DevTools, record only sanitized method/path/status/error data for
   failed requests and console errors. Retry one recoverable failure and
   confirm the selected case and filters remain visible.

Startup configuration inspected for this checklist: `docker-compose.yml`
defaults frontend port 5173, backend port 8000, and `ACDS_PUBLIC_API_URL`
defaults to `http://127.0.0.1:8000/api/v1`; `frontend/src/App.jsx` maps the
four protected dashboard routes; `frontend/src/utils/api.js` supplies the
module calls and bearer-token client behavior. No service was restarted for
this addendum.

## Runtime load attempt — 2026-11-04

Effective Compose inspection completed without exposing environment values:

```text
project: acds
backend build context: C:\ACDS
backend Dockerfile: ./backend/Dockerfile
backend source bind mounts: none
backend bind mounts: C:\ACDS\data -> /app/data; C:\ACDS\data\demo-reports -> /reports
backend dependency: mongo
```

The backend source is baked into the image by `backend/Dockerfile`; it is not
bind-mounted. A bounded `docker compose build backend` was started with the
existing project/configuration. It did not complete within the bounded
window, and only that build process was stopped. No `compose up`, recreate,
restart, `down`, volume operation, Mongo operation, frontend operation, or
project-identity change was performed.

Post-attempt read-only checks:

```text
backend /health: healthy
database component: healthy
live /api/v1/threats/investigations: present
live /api/v1/threats/investigations/import: absent
```

Current code is **not confirmed loaded**. Docker runtime loading is
**BLOCKED** by the uncompleted build; browser submission remains **FAIL** and
must be retested after an operator successfully rebuilds/recreates only the
backend with `--no-deps`.
## Isolated PDF freshness regression — 2026-11-05

Root cause: `PhishingInvestigationService.generate_report()` reused a generated
PDF whenever its artifact still existed, without comparing the stored report
`case_version` to the current case. Report-state persistence also advanced the
case `updated_at`, making report metadata indistinguishable from case changes.

The fix compares report and current case versions and keeps report-only writes
from advancing the case version. Focused regression result:

```text
python -m pytest -q --tb=short -p no:cacheprovider \
  backend/tests/test_phishing_security_acceptance.py::test_report_regeneration_uses_latest_decision_and_simulated_response \
  backend/tests/test_phishing_security_acceptance.py::test_investigation_report_is_idempotent_associated_and_retryable
2 passed, 2 warnings, exit 0, 22.19s
```

Against the isolated host stack (`127.0.0.1:8017`, database
`acds_acceptance_72fd0a1ab1f9`, separate reports), the authenticated sequence
import → generate/download → true-positive decision → approval → simulated
completion → regenerate/download passed. The report remained associated with
the same case, its case version changed, downloaded bytes changed, and
repeated generation kept the same report ID. Extracted PDF text confirmed the
case ID, `true_positive`, and `simulated_completed` in the regenerated file;
visual PDF inspection was not performed.

This is API/host-stack evidence, not browser evidence. Browser PDF freshness
remains **FAIL pending user browser retest**; Docker runtime loading remains
blocked by the unresolved backend image build.

## Synthetic PDF layout and history verification — 2026-11-06

The isolated synthetic case was `case_48d70a23e6ab4746947132709f6626a9` in
database `acds_acceptance_2efb29ccc309`; no application database or customer
records were used.

Fixes:

- `backend/services/incident_report_generator.py` now keeps the threat-summary
  heading/table together, preventing the final summary row from being stranded
  at the top of the next page. Recorded response executions are expanded from
  their persisted nested `actions` list. The report now displays the recorded
  action names and the persisted status/mode; missing values are shown as
  `Outcome not recorded (Execution mode not recorded)`, never inferred as
  `Unknown (Simulated)`.
- `frontend/src/components/Phishing/PhishingInvestigationPanel.jsx` now merges
  decision history with audit history by decision ID. Both stored records are
  retained; the UI does not render the same analyst decision twice.

Evidence:

- Isolated API inspection found one `decision_history` entry and one matching
  `analyst_decision` audit event (`decision_id` equal in both), so the duplicate
  was UI-only, not duplicate Mongo storage.
- The generated PDF contains the same case ID, `true_positive`,
  `simulated_completed`, `Email Quarantine`, `Sender Notification`, and
  `Simulated Completed (Simulated)`. Its decoded page streams put the complete
  `THREAT SUMMARY` block together; `Email ID` is no longer an orphan row at
  the top of the following page.
- Text/content verification and the regression below passed. Visual PDF
  verification is **UNVERIFIED**: Poppler, MuPDF, Ghostscript, and ImageMagick
  were unavailable. Edge headless screenshot attempts produced blank images,
  so they are not treated as visual passes. Browser acceptance remains
  **FAIL/blocked pending user retest**.

Focused commands and results:

```text
$env:PYTHONPATH='backend'; python -m pytest -q --tb=short -p no:cacheprovider backend/tests/test_four_module_pdf_content.py backend/tests/test_phishing_security_acceptance.py::test_report_regeneration_uses_latest_decision_and_simulated_response backend/tests/test_phishing_security_acceptance.py::test_investigation_report_is_idempotent_associated_and_retryable
5 passed, 2 warnings in 7.90s

node --test frontend/tests/phishing-investigation-ui.test.cjs frontend/tests/phishing-case-queue-rendered.test.cjs
7 passed, 0 failed

npm run lint
exit 0; no findings

npm run build
vite build succeeded; 17.78s; existing chunk-size warning only
```

The test suite and host isolated API path pass. No browser, Docker, restart,
or production-readiness claim is made.

## Pilot closeout status — 2026-11-06

Tested source revision: `1bdfd5e147b7c677e990fa2936c001fb6a282f3e`.
The working tree also contains uncommitted changes; automated results must
not be attributed to the commit alone.

The phishing retest is **USER-REPORTED**, not agent-observed. It is recorded
as operator evidence only and is intentionally separate from the automated
backend, rendered-frontend, lint, build, and isolated host-stack results.
No browser interaction, screenshot, console capture, or network-panel
inspection was performed by the agent in this closeout.

Automated/host evidence remains: PDF and history regressions passed; rendered
frontend tests passed; lint and production build passed. Docker acceptance is
**BLOCKED** by the 10-second Docker Engine probe timeout. Visual PDF
inspection, browser click-through, restart/crash recovery, and actual-model
evaluation remain unverified or deferred.

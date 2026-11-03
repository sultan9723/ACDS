# Phishing SOC security acceptance

## Role/action matrix

The release remains single-organization. There is no tenant boundary; all
authenticated users are in the same organization scope.

| Action | Unauthenticated | Authenticated `user` | `analyst` / `admin` | Enforcement/source |
|---|---:|---:|---:|---|
| Submit one investigation | 401 | allowed | allowed | JWT `get_current_user`; actor from returned user |
| Read queue/case/evidence/audit history | 401 | allowed | allowed | JWT dependency; case IDs are string keys, not client-supplied Mongo queries |
| Import/status/resume email batch | 401 | 403 | allowed | Route role check; bounded streaming body and Pydantic validation |
| Assignment/unassignment | 401 | 403 | allowed | Route role check; active analyst/admin assignee lookup; expected assignment version |
| Analyst notes/classification | 401 | allowed in current slice | allowed | JWT dependency, state transition, token-derived audit actor |
| Response approval/rejection | 401 | 403 | allowed | Role check; proposal version/hash captured |
| Simulated response execution | 401 | 403 | allowed | Role check; approved proposal hash/version must still match; execution remains simulated |
| Assistant start/status/cancel | 401 | 403 from assistant authorization | allowed | `PhishingInvestigationAgent._authorized`; owner or admin for run reads/cancel |
| Audit access | 401 | allowed through case detail | allowed | Audit is embedded in authorized case detail; no separate audit route exists |
| Incident PDF list/detail/download | 401 | 403 | allowed | `get_report_user`; report metadata association and report-root containment |

Missing, malformed, expired and revoked tokens are rejected by the existing
JWT dependency. The dependency reloads the user and rejects missing users and
inactive accounts. Request bodies are not trusted for actor, role, analyst or
approval identity; the route passes the dependency-returned user to services.

## Findings and fixes

1. The import route previously used `await request.body()`, so a request with
   no `Content-Length` could be fully buffered before the byte limit ran. It
   now reads `request.stream()` and rejects as soon as the cumulative bytes
   exceed `MAX_IMPORT_BYTES`.
2. Incident PDF endpoints were not protected by authentication and used
   metadata file paths directly. Incident list/detail/download/delete and
   legacy aliases now require analyst/admin authentication. The download and
   metadata path must have a known report ID and threat association, the
   filename must match metadata, and the resolved path must remain under the
   configured reports directory. Arbitrary path values return 404.
3. Response approval previously had no durable binding to the exact proposed
   actions. Cases now persist proposal version/hash at proposal creation and
   approval. Execution recomputes the hash and rejects changed proposals or
   old approvals without a binding.
4. Import validation errors could include Pydantic error text containing
   submitted values. The client-facing error is now a generic invalid-payload
   message; credentials/tokens are not included in the phishing audit fields.
5. React phishing components render email fields as text; no
   `dangerouslySetInnerHTML` or DOM `innerHTML` use was found in the inspected
   phishing UI. PDF generation escapes `&`, `<`, and `>` before ReportLab
   rendering. Legacy general routes still contain broad exception details in
   areas outside this scoped phishing security path and remain a hardening
   follow-up.

## Backup quiescence coverage

The Mongo quiescence gate is checked by the existing phishing case/import
store mutation methods and assistant run store mutations. Incident report
generation checks the same gate before creating a PDF/metadata record, and
the incident-report delete route checks it before removing a report file.
The scoped backup utility covers the five documented collections and report
metadata/PDFs.

Static writer search found no other production writers for the five phishing
collections or `incident_reports`; the separate audit collection is created
by migrations/fixtures but current case audit writes are embedded in the case
document. The legacy threat/scan writer modifies
`backend/data/phishing_test_run_store.json` only. Ransomware modifies
`reports/ransomware/ransomware_reports_metadata.json`, ransomware PDFs, and
`ransomware_incident_reports`; none are in the phishing backup scope. Explicit
local investigation fallback modifies `PHISHING_INVESTIGATIONS_PATH` (default
`backend/data/phishing_investigations.json`) and is outside the Mongo CLI.
These paths are not silently included in the phishing consistency claim.
Scheduler/legacy/external filesystem coverage remains code-inspection
evidence, not an independent-process runtime proof.

The lock does not pause arbitrary filesystem writers outside the incident
report generator and does not provide Mongo snapshot isolation. It is not
auto-expiring; a crashed owner leaves a visible lock. The explicit
`phishing_backup.py recover-lock --database <isolated-db> --owner <owner>
--confirm-no-active-work` path refuses recovery while active work exists and
was tested against a stale synthetic lock.

## Commands and results

All commands ran locally from `C:\ACDS`; no running application or Mongo was
restarted, and no destructive security test targeted existing data.

```powershell
$env:PYTHONPATH='backend'; python -m pytest -q backend/tests/test_phishing_security_acceptance.py
```

Result: **6 passed, 2 warnings in 5.53s**. Covered missing/invalid/expired/
inactive tokens, streaming import limit without `Content-Length`, forged
actor/role fields, proposal version/hash invalidation, PDF auth/path
containment, and shared-case-read versus restricted-operation enforcement.

```powershell
$env:PYTHONPATH='backend'; python -m pytest -q backend/tests/security/test_auth_hardening.py backend/tests/test_phishing_investigation_slice.py backend/tests/phishing_detection/test_demo_api_acceptance.py
```

The earlier combined run completed **33 passed, 12 warnings in 13.30s**;
the focused security file was then rerun after its fixture correction with
the 5-pass result above. Warnings were existing Pydantic/multipart and
scikit-learn model-version warnings.

The previously completed isolated authenticated Mongo backup acceptance
remains **3 passed** and is documented in
`SOC_BACKUP_RESTORE_HANDOFF.md`. It did not exercise the user's running
instance. The current security changes are backend-only; no frontend files
were changed for this task. Existing frontend lint/build evidence remains in
`FINAL_DEMO_ACCEPTANCE.md`.

After the writer-boundary changes, the authenticated isolated acceptance
suite completed **4 passed, 1 warning** in a fresh unique database. The added
independent subprocess writer test proved blocked-then-resumed behavior and
explicit stale-lock recovery; no application or Mongo restart was performed.

## Remaining blockers

- No Docker or browser acceptance was performed; browser acceptance remains
  blocked.
- No live-instance quiescence rehearsal was performed by instruction.
- Mongo snapshot/crash consistency, arbitrary external filesystem writers,
  stale-lock recovery, authentication-secret restoration and backup
  encryption remain unverified/unsupported by this slice.
- Single-organization authorization is not multitenant isolation.
- The audit history is application-level persisted data, not tamper-proof.
- Local-model evaluation remains deferred; no model was installed or called.
- This is not a production-readiness claim.

Current HEAD: `956ebf00ac5d77da174ac1575bf04cfbd6c406ef`.
Relevant uncommitted changes include the phishing route/service/report
hardening, this security test and handoff, plus prior backup/restore and
pre-existing demo/runtime/report changes. None were discarded.

# SOC phishing case queue handoff

Date: 2026-11-03  
Branch: `demo/recruiter-verification`  
Existing slice reused: `SOC_PHISHING_SLICE_HANDOFF.md` and
`SOC_PHISHING_RELIABILITY_HANDOFF.md`

## What changed

The existing `PhishingInvestigationStore`, `PhishingInvestigationService`,
authenticated threats router, and `PhishingInvestigationPanel` remain the
canonical implementation. No second case store or detector was added.

Backend additions:

- `GET /api/v1/threats/investigations` returns bounded pages (`page_size` 1–100)
  with stable two-key ordering: the requested field plus `case_id` in the same
  direction. Supported sort fields are `updated_at`, `created_at`, `case_id`,
  and `severity`.
- Validated filters are `status` (comma-separated known lifecycle states),
  `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNKNOWN`), `assigned_to`
  (owner ID or email), `unassigned`, `mine`, `created_from`, and `created_to`.
  Incompatible assignment filters and reversed dates return `422`.
- Queue responses contain only `case_id`, subject summary, severity, status,
  owner, assignment version, and timestamps. They exclude event content,
  evidence, pipeline traces, internal Mongo `_id`, and response details.
- `POST /api/v1/threats/investigations/{case_id}/assignment` assigns or
  unassigns a case. The requester must be an authenticated analyst/admin;
  the assignee must be active and have analyst/admin role. Assignment updates
  require `expected_assignment_version`, are atomically checked in Mongo, and
  audit `case_assignment_changed` in the existing embedded audit history.
- Cases created before `assignment_version` existed are treated as version 0
  for the first assignment, preserving compatibility without rewriting data.

Frontend additions:

- `PhishingCaseQueue` is integrated into the existing phishing page.
- Filters and the selected `case` are stored in the page query string, so
  reload restores the selected detail and filter state.
- The queue displays case ID, subject, severity, status, owner, and updated
  time with loading, empty, failure, and retry states.
- Selecting a row loads the existing persisted investigation detail. The
  detail panel keeps classification, case status, response approval, and
  simulated execution controls separate, and adds optimistic-concurrency
  assignment input.

## Permission rules

| Action | Authenticated user | Analyst/admin | Enforcement |
|---|---:|---:|---|
| Read queue or case detail | yes, single-organization scope | yes | JWT dependency |
| Submit investigation | yes | yes | JWT dependency |
| Classify case | yes in current slice | yes | Existing route/state rules |
| Assign/unassign case | no | yes | JWT role + active assignee validation |
| Approve simulated response | no | yes | Existing route role check |
| Execute simulated response | no | yes | Existing route role check |

“My cases” matches the authenticated token-derived user ID or email. No body
field can replace the acting identity. Assignment targets are looked up from
the existing active user records; ordinary `user` accounts are not eligible
assignees. Ownership remains single-organization and does not provide
multi-tenant isolation.

## Verification commands and results

Commands were run locally in `C:\ACDS`. No Docker command, browser automation,
Mongo runtime, restart, deployment, or production acceptance was performed.

```text
$env:PYTHONPATH='backend'; python -m py_compile backend/services/phishing_investigation_service.py backend/api/routes/threats.py
=> passed

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py
=> 15 passed, 6 warnings in 11.17s

$env:PYTHONPATH='backend'; pytest -q backend/tests/test_phishing_investigation_slice.py -k 'queue or assignment'
=> 3 passed, 12 deselected, 2 warnings in 5.36s

$env:PYTHONPATH='backend'; pytest -q backend/tests
=> 142 passed, 1 skipped, 14 warnings in 21.33s

cd frontend; node tests/phishing-investigation-ui.test.cjs
=> 3 passed

cd frontend; npm.cmd run lint
=> passed with zero ESLint findings

cd frontend; npm.cmd run build
=> passed; Vite reported the existing stale Browserslist warning and
   existing large-chunk warning (987.85 kB minified JS)
```

Focused API tests exercise exact FastAPI requests for authenticated queue
loading, page size and stable sorting, combined filters, invalid status/sort
inputs, content/evidence exclusion, assignment validation, user-role `403`,
stale assignment `409`, missing case `404`, audit attribution, and failed
assignment persistence. They also reload the selected persisted case and keep
the existing detector/evidence tests.

The frontend test is a source/wiring and bundled-module check. It verifies the
queue is included, query-string selection is wired, queue filters/retry state
exist, and the exact API helper paths/payload fields are present. No browser
rendering or click-through was performed; therefore browser behavior is not
claimed as accepted.

## Persistence and concurrency guarantees

- Mongo remains the default durable mode and uses projection for queue reads.
  Assignment uses a database-side expected-version predicate, so a stale
  assignment cannot silently overwrite a newer assignment.
- Local JSON remains an explicitly selected development fallback. Its
  process-local lock and version check are covered by tests but are not a
  cross-process database guarantee.
- Assignment audit and owner changes are included in the same persisted case
  update. Failure-injection coverage verifies neither the owner nor audit entry
  changes when the local write fails.
- No claim is made for cross-process Mongo concurrency, restart durability,
  backup/recovery, or exactly-once external execution.

## Remaining limitations and acceptance steps

- Mongo connection, index/projection behavior against live BSON data, and
  cross-process stale-update races require a configured Mongo acceptance run.
- Active-user assignment resolution needs live user records; this was mocked
  in focused API tests and was not verified through login/browser.
- Browser acceptance remains outstanding: login, open Phishing, apply status,
  severity, assigned, unassigned, date, and My cases filters; select a row;
  refresh and confirm the `case` URL restores detail; assign to an active
  analyst; verify stale/forbidden errors are visible; reload evidence.
- The product remains single-organization and demo/simulated response actions
  remain non-enforcing. No production-readiness claim is made.

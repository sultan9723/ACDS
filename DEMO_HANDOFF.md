# ACDS demo handoff

Verified on 2026-10-25, branch `demo/working-baseline`.

## Current working state

- Backend: `http://localhost:8000`; health, MongoDB and phishing model healthy.
- Frontend: `http://127.0.0.1:5173`; HTTP 200. Existing configuration uses the real API (`VITE_USE_MOCK=false`).
- MongoDB uses `acds_demo_mongodata` through the existing override. `acds_mongodata` and `acds-mongo-backup` were preserved and confirmed present.
- Existing migration 008 fix and all pre-existing changes were preserved. Applied versions: 001, 002, 003, 004, 007, 008, 009, 010, 011. No migrations were rolled back.
- `demo@example.com` exists as an active admin with a bcrypt hash. Its previous password mismatch cannot be diagnosed further without secure entry of a known password. No successful login has yet been established in this session.
- Real Run Test API completed five samples in 2.584 seconds: five saved scans, three threats, three reports, zero operation failures. Session: `PHISH-565DF46E`.
- The existing dataset loader selected `curated_builtin_fallback` because no local dataset is configured. This is the product's existing sample-input flow, with real model inference and persistence, not substituted API results. Accuracy on this small batch was 60% (one false positive and one false negative).
- Verified incident `THR-DF2CF483`, scan `SCAN-DD37FFE4`, report `RPT-35E5CF13`. Submitted a false-positive review matching this sample's legitimate ground truth.
- All five scans, incident details, saved verdict, and identical PDF bytes survived both backend container recreation and a subsequent explicit backend restart.

## Files changed

- `docker-compose.yml`: removed `./models:/app/models`, which hid Python schemas and broke auth test collection. Actual ML artifacts remain available in `backend/ml/models`. Added `./data/demo-reports:/reports` so generated PDFs survive container recreation.
- `backend/scripts/demo_admin.py`: masked terminal recovery for the existing active admin; enforces existing complexity policy and bcrypt's byte limit, confirms entry, persists only a hash, and verifies normal HTTP login plus `/auth/me`. `--verify-only` checks the same password without resetting it. Refuses unmasked/non-interactive input; never prints or saves passwords/tokens.
- `backend/tests/security/test_demo_admin.py`: five focused checks for rejected passwords, confirmation mismatch, reset/verify behavior, and secret-free evidence/output.
- `DEMO_HANDOFF.md`: this handoff.
- Runtime data: existing `data/incidents.json` and `data/phishing_test_run_store.json` were updated by real test operations. Existing container PDF files and metadata were copied intact to `data/demo-reports` before recreation. Verification outputs are `.tmp/demo-*.json` and `.tmp/demo-*.pdf`. MongoDB contains the real scan/review records.
- Pre-existing migration edits, backup file, Compose override, and tracked `frontend/node_modules` changes remain untouched. No `.env` files were overwritten; no commits, pushes, volume deletions, or database resets were performed.

## Checks and results

| Check | Result |
| --- | --- |
| Frontend production build: `npm.cmd run build` | PASS; existing large-chunk and stale Browserslist warnings |
| Auth hardening + phishing product tests | PASS: 12 tests after mount repair; initially failed schema import because of mount conflict |
| New masked recovery tests | PASS: 5 tests |
| Non-interactive recovery refusal | PASS: exits before asking for or changing a password |
| Backend health, model, database, frontend HTTP | PASS |
| Run Test endpoint, scan list, incident details, analyst review | PASS through real HTTP APIs |
| PDF download | PASS: HTTP 200, `application/pdf`, `%PDF-`, 4,480 bytes |
| Records/review/PDF after recreation and restart | PASS; PDF SHA-256 unchanged |
| Schema import and migration status | PASS |
| Browser interaction and PDF visual rendering | NOT VERIFIED; no browser provider or local PDF renderer available |
| Demo login and login after restart | NOT VERIFIED; secure local password entry is pending |

Test commands from `C:\ACDS`:

```powershell
docker compose exec -T backend python -m pytest tests/security/test_auth_hardening.py tests/phishing_detection/test_phishing_product_workflow.py tests/security/test_demo_admin.py -q
cd C:\ACDS\frontend
npm.cmd run build
```

The 12 existing tests and five new tests were run in separate successful invocations. Deprecation warnings remain. Regression tests use isolated test fixtures; live verification used actual running services and persisted records.

## Exact startup commands

Start Docker Desktop, then in PowerShell:

```powershell
cd C:\ACDS
docker compose up -d mongo backend
Invoke-RestMethod http://localhost:8000/health
```

In a separate PowerShell terminal (skip if the existing frontend is already serving port 5173):

```powershell
cd C:\ACDS\frontend
npm.cmd run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

Use `npm.cmd` on this Windows machine because PowerShell blocks `npm.ps1`. Keep `docker-compose.override.yml` in place to select the demo volume. Do not use `docker compose down -v`.

## Remaining local steps

1. Set a known password securely; do not paste it into chat or a command argument:

   ```powershell
   cd C:\ACDS
   docker compose exec backend python scripts/demo_admin.py
   ```

   Enter and confirm at the masked prompts: 12+ characters, uppercase, lowercase, number, special character, at most 72 UTF-8 bytes. The command requires the existing active administrator and never changes its role. It prints PASS only after a real HTTP login and authenticated admin profile succeed. Non-secret proof is saved to `data/demo_login_verification.json`. Existing lockouts are not bypassed; HTTP 429 requires waiting for the lockout to expire.

2. In your browser, log in at `http://127.0.0.1:5173`, open Email Phishing, use Run Test, select a result, submit an appropriate analyst verdict, then open Reports > PDF Incident Reports and download/open its PDF. Report visible failures without sharing credentials. No browser verification is claimed by this handoff.

3. Confirm the same password after restart:

   ```powershell
   cd C:\ACDS
   docker compose restart backend
   Invoke-RestMethod http://localhost:8000/health
   docker compose exec backend python scripts/demo_admin.py --verify-only
   ```

   Wait for health to respond before the final command. Log out and back in through the browser and confirm saved scans/reviews and the PDF remain accessible. Record the results here. The complete demo baseline remains unconfirmed until these local steps succeed.

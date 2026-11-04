# SOC Docker Acceptance

Date: 2026-11-04  
Release candidate: `0eb26f393b4d3f88bd928421657313239d303adf`

## Scope and safety

This was an attempted isolated Docker acceptance. No existing application
container, volume, database, or report directory was restarted or reused.
No `down -v`, volume prune, Docker reset, deployment, or destructive cleanup
was run. C: had 10.96 GB free at the start and remained above the 5 GB stop
threshold.

## Configuration inspection

Inspected without reading README files:

- `backend/Dockerfile` uses `python:3.10-slim`, copies `requirements.txt`,
  and does not install `requirements-lock.txt`.
- `docker-compose.yml` uses fixed container names (`acds-backend`,
  `acds-mongo`, `acds-mongo-express`), fixed host ports 8000, 27017, and
  8081, and the named `mongodata` volume. These defaults cannot be used for
  an isolated project without an explicit override of names, ports, and
  volumes.
- The committed `requirements-lock.txt` is a Windows x86_64/Python 3.12
  resolution. It is not evidence of Linux compatibility. The Docker image
  currently resolves the range-based `requirements.txt` under Python 3.10.
- The Dockerfile copies `backend`, including the saved phishing model path,
  but model loading in a Linux image was not tested.

## Bounded engine probe

Commands:

```powershell
$free=(Get-PSDrive C).Free/1GB
docker version --format '{{.Server.Version}}'
```

Result: `docker.exe` was present at `C:\Program Files\Docker\Docker\resources\bin\docker.exe`,
but the Docker server probe was bounded to 5 seconds and timed out without a
server response. The Windows `com.docker.service` status was `Stopped`.

No Compose project, image build, container, volume, or isolated database was
created. Consequently, all container runtime checks are **BLOCKED**, not
passed:

- Linux dependency resolution and `pip check`
- Linux phishing model loading/inference
- startup, migrations, and index creation
- synthetic login/import/case workflow
- matching PDF generation/download
- isolated backend restart and persisted evidence/report reload

The exact isolated command that can be used when Docker Engine is available
is intentionally not run here because the current Compose file requires
overrides for fixed names, ports, and volumes. The required rerun must use a
unique Compose project and explicit isolated resources, for example a
project-specific override that maps backend to an unused loopback port,
Mongo to an isolated named volume, and reports to a separate host directory.
It must not reuse `acds-backend`, `acds-mongo`, `acds_demo_mongodata`, or the
application database.

## Evidence classification

| Check | Result | Evidence |
|---|---|---|
| Disk safety | PASS | 10.96 GB free; no new build/test writes after probe |
| Docker CLI present | PASS | `docker.exe` resolved |
| Docker Engine reachable | BLOCKED | 5-second `docker version` timeout; service stopped |
| Linux dependency lock | BLOCKED | Windows lock only; Docker build unavailable |
| Docker phishing workflow | BLOCKED | No isolated containers started |
| Docker persistence/reload | BLOCKED | No isolated backend available |
| Browser walkthrough | USER-REPORTED COMPLETE / NOT AGENT-OBSERVED | No browser automation performed |
| PDF visual/content extraction | UNVERIFIED | Only association/download and `%PDF-` header are confirmed; field extraction/rendering unavailable |
| Actual-model evaluation | DEFERRED | No assistant/model evaluation performed |

## Remaining Docker gate

Start Docker Engine through the normal operator-controlled Windows path, then
rerun this acceptance with a separate Compose project and explicit resource
overrides. Do not infer Linux or Docker compatibility from the Windows lock,
host API workflow, or prior Mongo tests.


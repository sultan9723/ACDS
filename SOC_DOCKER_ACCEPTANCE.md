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

- `backend/Dockerfile` now uses `python:3.12-slim` and installs the pinned
  `requirements-lock.txt`.
- `docker-compose.yml` uses fixed container names (`acds-backend`,
  `acds-mongo`, `acds-mongo-express`), fixed host ports 8000, 27017, and
  8081, and the named `mongodata` volume. These defaults cannot be used for
  an isolated project without an explicit override of names, ports, and
  volumes.
- The committed `requirements-lock.txt` is now documented as the Python 3.12
  Linux x86_64 release-candidate set. It was adjusted after targeted
  manylinux CPython 3.12 artifact checks; complete Docker installation and
  `pip check` remain unverified because the engine is unavailable.
- The Dockerfile copies `backend`, including the saved phishing model path,
  but model loading in a Linux image was not tested.

## Dependency alignment and bounded engine probe

Commands:

```powershell
$free=(Get-PSDrive C).Free/1GB
docker version --format '{{.Server.Version}}'
```

Result: `docker.exe` was present at `C:\Program Files\Docker\Docker\resources\bin\docker.exe`,
but the Docker server probe was bounded to 5 seconds and timed out without a
server response. The Windows `com.docker.service` status was `Stopped`.

The targeted Linux artifact check used:

```powershell
$py='C:\ACDS-checkpoint-ed93c58\.venv\Scripts\python.exe'
& $py -m pip download --no-deps --only-binary=:all: `
  --platform manylinux_2_17_x86_64 --python-version 3.12 `
  --implementation cp --abi cp312 --dest F:\acds-linux-wheelcheck-20261104 `
  -r requirements-lock.txt
```

The metadata-only Linux resolver completed successfully with exit code 0 and
listed all 99 pinned packages for installation. It did not install anything
into the project or global environment. The earlier wheel-download attempts
exposed and led to correction of the incompatible pins recorded in the
handoff; actual wheel installation remains unverified.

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
| Linux dependency resolution | PASS (metadata only) | `pip install --dry-run --ignore-installed --no-deps --only-binary=:all:` completed with exit code 0 for all 99 pins |
| Linux wheel installation | BLOCKED | Docker Engine unavailable; no Linux environment installed |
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

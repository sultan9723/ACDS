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

## Repeatable pilot topology prepared on 2026-11-04

The Compose configuration now defines the supported installation as a
production-built frontend, FastAPI backend, and authenticated MongoDB. The
base file does not publish MongoDB; `docker-compose.override.yml` is an
explicit development-only loopback exposure. Project name, host ports,
bind-mounted data/reports paths, Mongo volume name, public API URL, and
enforcement flags are environment-configurable. The backend image no longer
mounts source code, and the frontend is built into an Nginx image with SPA
fallback. Backend and Mongo healthchecks gate startup; migrations continue to
run from the backend startup hook.

Required settings are still validated by Compose/backend without printing
values: `MONGO_INITDB_ROOT_USERNAME`, `MONGO_INITDB_ROOT_PASSWORD`, and
`JWT_SECRET_KEY` (32 or more characters). Secure administrator initialization
remains the existing one-time bootstrap path (`BOOTSTRAP_ADMIN_ENABLED` plus
masked credentials, then disable it) or `backend/scripts/demo_admin.py` for
the existing demo administrator. No LLM runtime is required and real
enforcement defaults to disabled.

Read-only configuration validation used synthetic environment values only:

```powershell
$env:MONGO_INITDB_ROOT_USERNAME='validation-user'
$env:MONGO_INITDB_ROOT_PASSWORD='validation-password-not-used'
$env:JWT_SECRET_KEY='validation-secret-32-characters-not-used'
$env:ACDS_PROJECT_NAME='acds_validation_only'
$env:ACDS_BACKEND_PORT='18080'
$env:ACDS_FRONTEND_PORT='15173'
$env:ACDS_MONGO_PORT='37017'
$env:ACDS_MONGO_EXPRESS_PORT='18081'
$env:ACDS_MONGO_VOLUME_NAME='acds_validation_only_volume'
docker compose config --quiet
```

This command was not run because the bounded Docker client/server probe timed
out and Docker Engine was not available. It is the first validation command
after an operator starts Docker. Do not run it with application credentials
or application volume names for a rehearsal.

Supported operator procedure (Docker acceptance still pending):

```powershell
$env:COMPOSE_PROJECT_NAME='acds-pilot-<unique-name>'
$env:ACDS_PROJECT_NAME=$env:COMPOSE_PROJECT_NAME
$env:ACDS_BACKEND_PORT='18080'
$env:ACDS_FRONTEND_PORT='15173'
$env:ACDS_MONGO_PORT='37017'       # only for the explicit dev override
$env:ACDS_MONGO_EXPRESS_PORT='18081'
$env:ACDS_MONGO_VOLUME_NAME='acds-pilot-<unique-name>-mongo'
$env:ACDS_DATA_DIR='F:/acds-pilot-<unique-name>/data'
$env:ACDS_REPORTS_DIR='F:/acds-pilot-<unique-name>/reports'
$env:ACDS_PUBLIC_API_URL='http://127.0.0.1:18080/api/v1'
docker compose -p $env:COMPOSE_PROJECT_NAME config --quiet
docker compose -p $env:COMPOSE_PROJECT_NAME up -d --build
docker compose -p $env:COMPOSE_PROJECT_NAME ps
docker compose -p $env:COMPOSE_PROJECT_NAME logs --tail=100 backend
```

The production topology omits the override file so Mongo remains internal.
Use `-f docker-compose.yml -f docker-compose.override.yml` only when a local
operator explicitly needs loopback Mongo access. Stop with `docker compose
down` (never `down -v`); retain the named volume and report directory. Run
the existing quiesced backup CLI before upgrades. Restore only to a new
database and report directory using its refusal checks, then validate before
pointing a new installation at it. Rollback means stopping the isolated
project, preserving its data, restoring the prior application image/source
and configuration, and starting it against the explicitly selected restored
targets; no automatic rollback or destructive cleanup is provided.

This remains a scoped pilot installation procedure, not full disaster
recovery. Legacy `malware_scans`, `ransomware_scans`, `threats`, and demo-run
collections remain outside the shared phishing backup scope.
## Docker preflight retry — 2026-11-06

Disk preflight passed with **9.45 GiB** free, above the 5 GiB minimum.
Current HEAD was `1bdfd5e147b7c677e990fa2936c001fb6a282f3e`; existing working
tree changes were preserved.

The first bounded Docker Engine check was:

```powershell
docker version --format '{{.Server.Version}}'
```

It produced no response after two 10-second polls and was stopped with exit
code 1. Because the Engine was unresponsive, the builder check and backend
build were not run, and no Compose project, container, volume, Mongo data,
report directory, or existing `acds` service was changed.

Docker installation acceptance remains **BLOCKED** at Engine availability.
Startup, migrations, admin login, model inference, four-module imports,
isolated restart persistence, and clean Compose installation are **UNVERIFIED**
for this attempt. No browser or model evaluation status was changed.

## Docker Engine probe — 2026-11-06

A fresh single probe was run with a hard 10-second process deadline:

```powershell
docker version --format {{.Server.Version}}
```

Result: `DOCKER_PROBE_TIMEOUT` after approximately 10.4 seconds; the probe
process was terminated. No server version was returned. Builder responsiveness,
disk space, Compose startup, and all application checks were therefore not run.
Docker acceptance is **BLOCKED**. The existing `acds` project, containers,
volumes, databases, reports, and source were not changed.

## Commit 9f84ea7 pilot-install rehearsal — 2026-11-06

Requested candidate: `9f84ea76fb59b7f8e5851a0839766fd61c7f698a`.

The required single Docker Engine probe was run with a hard 10-second
deadline:

```powershell
docker version --format {{.Server.Version}}
```

Result: `DOCKER_PROBE_TIMEOUT`; no server version was returned. Acceptance
is **BLOCKED** at Engine availability. Per the bounded-stop rule, builder
responsiveness, free-space verification, clean-checkout rehearsal, Compose
startup, migrations, login, model inference, four-module imports,
restart persistence, and PDF persistence were not run. The current working
tree and existing `acds` stack were not changed.

## Read-only Engine diagnosis — 2026-11-06

The active Docker configuration is:

```text
Docker Desktop: 4.76.0.228118
currentContext: desktop-linux
endpoint: npipe:////./pipe/dockerDesktopLinuxEngine
named pipes: docker_engine=True, dockerBackendApiServer=True, dockerAPIProxyControl=True
Docker Desktop processes: present/responding
com.docker.service: Stopped (Manual)
```

Bounded `docker context show` and `docker context ls` calls both timed out.
Bounded `wsl --status` and `wsl --list --verbose` exited without distro/status
output. No restart or state change was attempted.

The first concrete local errors were:

```text
2026-11-06T10:38:35Z  GET /containers/json: No response from server (Headers Timeout Error)
2026-11-06T10:40:51Z  backend /time request timed out: Get "http://ipc/time": context deadline exceeded
2026-11-06T05:07:49Z  WSL (136) ERROR: CheckConnection: getaddrinfo() failed: -5
2026-11-06T11:27:49Z  GET /containers/.../json: No response from server (Headers Timeout Error)
```

These records support a wedged or unresponsive Docker Desktop Linux backend
or its internal WSL/IPC path, rather than an ACDS project, volume, or
application configuration error. The smallest recovery step supported by
this evidence is for an operator to restart Docker Desktop only, wait for
`dockerDesktopLinuxEngine` to respond, and rerun the bounded `docker version`
probe. Restarting WSL, resetting Docker Desktop, pruning, or touching ACDS
resources was not performed or recommended by this diagnosis.

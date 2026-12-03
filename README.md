# ACDS — AI-Driven Autonomous Cyber Defense System

[![CI](https://github.com/sultan9723/ACDS/actions/workflows/ci.yml/badge.svg?branch=develop)](https://github.com/sultan9723/ACDS/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688)
![React](https://img.shields.io/badge/frontend-React%20%2B%20Vite-61DAFB)
![License](https://img.shields.io/badge/license-see%20LICENSE-lightgrey)

ACDS is a security operations platform for banks and financial services. It detects **phishing, ransomware, malware and credential-stuffing** attacks, takes an automated response (SOAR-style), writes an incident report, and puts the incident in front of an analyst whose verdict is captured for retraining.

It began as my BS Information Technology final-year project (NUML Islamabad, December 2025) and has since been hardened toward a deployable product.

![ACDS security operations dashboard](docs/screenshots/dashboard.png)

---

## MVP status

_Last updated: December 2026_

**Overall: working MVP.** The full detect → respond → report → analyst-review loop runs end to end for all four threat types. Phishing is the most complete module. The other three run on their rule-based layers by default because their trained model files are not yet shipped in the repo.

| Area | What it does | Status |
|---|---|---|
| **Phishing detection** | TF-IDF + Logistic Regression model scores emails; extracts URLs and indicators; analyst review queue | ✅ Working (ML model shipped) |
| **Ransomware detection** | 3 layers: command-behaviour analysis, PE-header analysis of executables, mass-encryption detection | 🟡 Working on rules + heuristics. Trained model not shipped yet. |
| **Malware detection** | Static executable analysis (hashes, entropy, imports, YARA) and behavioural scoring | 🟡 Working on heuristics. Trained model not shipped yet. |
| **Credential-stuffing detection** | Behavioural signals per IP and username: failure rates, username spread, velocity, user-agent and country variation | 🟡 Working on rules. ML model is experimental (see note below). |
| **Automated response (SOAR)** | Rule-mapped actions: quarantine/isolate file, isolate host, block sender, reset credentials, alert SOC, notify user/admin | ✅ Working (rule-based) |
| **Incident reports** | Per-incident PDF reports with indicators, timeline and actions taken ([sample](docs/sample-reports/credential-stuffing-report-sample.pdf)) | ✅ Working (templated, not LLM-generated) |
| **Analyst feedback** | True/false-positive verdicts stored and exported as a retraining dataset | 🟡 Captured and exported; retraining is run manually |
| **Dashboard** | React SOC console: live threat feed, per-module views, reports, logs | ✅ Working |
| **Auth and security** | JWT with roles, enforced strong secrets, login rate limiting and lockout, configurable CORS | ✅ Working |
| **Persistence** | MongoDB, with a bounded local fallback so the app still runs if the database is down | ✅ Working |
| **CI** | GitHub Actions: lint, 79 backend tests, frontend production build | ✅ Enforced on `main` and `develop` |
| **Live deployment** | Public hosted demo | ⏳ Not yet deployed |
| **LLM agent layer** | Tool-using investigation agent with guardrails and an evaluation set | ⏳ Planned ([roadmap](docs/roadmap/01-agentic-architecture.md)) |

### Model results

**Phishing (shipped model, v2.0.0).** Trained on the public [`zefang-liu/phishing-email-dataset`](https://huggingface.co/datasets/zefang-liu/phishing-email-dataset): 14,920 training and 3,730 held-out test emails, 5,000 TF-IDF features (1–2 word n-grams).

| Accuracy | Precision | Recall | F1 | ROC-AUC | 5-fold CV accuracy |
|---|---|---|---|---|---|
| 95.9% | 93.0% | 96.8% | 94.9% | 0.993 | 96.6% ± 0.3% |

On the test set: 1,419 true positives, 2,158 true negatives, 106 false positives, 47 false negatives. Like any model trained on a single public dataset, it should be checked on emails from other sources before anyone relies on it.

**Credential stuffing (experimental).** The training script ([`ml_training/train_credential_stuffing.py`](ml_training/train_credential_stuffing.py)) labels each event using the same rule thresholds that produce its input features. So the near-100% scores in `reports/credential_stuffing_model_metrics.json` mean the model has learned the rules. They do not measure detection of real attacks. The detector therefore runs on rules by default. Labelled attack data is the next step for this module.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources
        E[Email samples]
        C[Endpoint commands<br/>and executables]
        L[Login events]
    end

    subgraph Backend["FastAPI backend"]
        API[REST API<br/>JWT and roles]
        subgraph Detect["Detection agents"]
            P[Phishing<br/>TF-IDF + LR]
            R[Ransomware<br/>3 layers]
            M[Malware<br/>static + behavioural]
            CS[Credential stuffing<br/>behavioural rules]
        end
        O[Orchestrator agents]
        RESP[Response agent<br/>SOAR rules]
        REP[Report agent<br/>PDF]
        FB[Feedback service]
    end

    DB[(MongoDB)]
    UI[React SOC dashboard]
    A((Analyst))

    E --> API
    C --> API
    L --> API
    API --> P
    API --> R
    API --> M
    API --> CS
    P --> O
    R --> O
    M --> O
    CS --> O
    O --> RESP
    O --> REP
    RESP --> DB
    REP --> DB
    DB --> UI
    UI --> A
    A -->|verdict| FB
    FB -->|retraining data| DB
```

Each threat type has its own detection, explanation, response and report agents, coordinated by an orchestrator. More detail:

- [Agent architecture](docs/AGENT_ARCHITECTURE.md)
- [Ransomware three-layer design](docs/RANSOMWARE_DETECTION_ARCHITECTURE.md)
- [SOAR response rules](docs/SOAR_RULES.md)
- [System design](docs/SYSTEM_DESIGN.md)
- [Auth hardening baseline](docs/production-hardening/auth-hardening-baseline.md)

![Ransomware three-layer scanner](docs/screenshots/ransomware-scanner.png)

---

## Tech stack

| Layer | Tools |
|---|---|
| Backend | Python, FastAPI, Pydantic, APScheduler, structlog |
| ML | scikit-learn, pandas, NumPy, NLTK, Hugging Face `datasets` |
| Data | MongoDB (pymongo / motor) |
| Frontend | React 18, Vite, Tailwind CSS, Recharts |
| Reports | ReportLab (PDF) |
| Security | JWT (PyJWT), bcrypt (passlib), login rate limiting |
| DevOps | Docker, Docker Compose, GitHub Actions |

---

## Quickstart

### Option A — Docker (backend + MongoDB)

```bash
git clone https://github.com/sultan9723/ACDS.git
cd ACDS
cp .env.example .env    # set JWT_SECRET_KEY to a random value of 32+ characters
docker compose up --build
```

This starts the API on port 8000 together with MongoDB. To run the dashboard, start the frontend as shown in Option B.

### Option B — run locally

Needs Python 3.10+ and Node 20+. MongoDB is optional: without it, the backend runs in a degraded local mode.

```bash
# Backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp backend/.env.example backend/.env    # set JWT_SECRET_KEY (32+ random characters)
cd backend && uvicorn main:app --reload --port 8000

# Frontend (second terminal)
cd frontend && npm install && npm run dev
```

The API runs at `http://localhost:8000` (interactive docs at `/docs`) and the dashboard at `http://localhost:5173`.

To log in on a fresh database, enable the one-time bootstrap admin in `backend/.env`: set `BOOTSTRAP_ADMIN_ENABLED=true` and fill in `BOOTSTRAP_ADMIN_EMAIL` / `BOOTSTRAP_ADMIN_PASSWORD`. Turn it off again once the first admin exists.

### Running the tests

```bash
export JWT_SECRET_KEY=any-local-test-secret-at-least-32-chars
python -m pytest backend/tests -q
```

`test_cases/` holds end-to-end API checks, one file per use case. They run against a live server (`ACDS_API_BASE_URL`, default `http://127.0.0.1:8000/api/v1`) and are not part of CI.

---

## Repository layout

```
backend/        FastAPI app: api/routes, agents, ml, services, database, config, tests
frontend/       React + Vite SOC dashboard
ml_training/    Training notebooks and scripts (phishing, ransomware, malware, credential stuffing)
docs/           Architecture, SOAR rules, roadmap, screenshots, sample reports
specs/          Feature specifications per module
test_cases/     Live-API use-case tests
lab/            Attacker / victim simulation environment notes
data/, models/  Runtime data and model locations (large artifacts are not committed)
```

---

## Roadmap

The full plan is in [`docs/roadmap/`](docs/roadmap/README.md). In priority order:

1. **Deploy a public demo** using the existing demo mode.
2. **Ship the ransomware and malware model files**, with versioning recorded on every prediction.
3. **Credential stuffing:** train on independently labelled attack data instead of rule-derived labels.
4. **LLM investigation agent** for phishing: tool use, an approval tier before destructive actions, and an adversarial evaluation set.
5. **Audit trail and rollback** for every automated response action.
6. **Control mapping** of ACDS against SAMA CSF / ISO 27001 Annex A.

---

## Author

**Sultan Qaiser**: [GitHub](https://github.com/sultan9723) · [LinkedIn](https://www.linkedin.com/in/sultan-qaiser-4780281b7)

Thanks to the contributors who worked on hardening the phishing module, data layer and reliability.

See [LICENSE](LICENSE) for licence terms.

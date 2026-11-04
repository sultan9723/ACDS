from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from services import credential_stuffing_service as credential_module
from services import phishing_investigation_service as investigation_module
from services.credential_stuffing_service import CredentialStuffingService
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from api.routes import auth as auth_routes
from api.routes import credential_stuffing as credential_routes
from main import app


class Collection:
    def __init__(self):
        self.docs = []

    def create_index(self, *_args, **_kwargs):
        return "idx"

    def insert_one(self, doc):
        self.docs.append(dict(doc))

    def find_one(self, query, *_args, **_kwargs):
        for doc in self.docs:
            if all(doc.get(key) == value for key, value in query.items() if not key.startswith("$")):
                return dict(doc)
        return None

    def find(self, query=None, *_args, **_kwargs):
        query = query or {}
        return [dict(doc) for doc in self.docs if all(doc.get(key) == value for key, value in query.items() if not key.startswith("$"))]

    def update_one(self, query, update, upsert=False, **_kwargs):
        doc = self.find_one(query)
        if doc is None and upsert:
            doc = dict(query)
            self.docs.append(doc)
        if doc is None:
            return type("Result", (), {"matched_count": 0})()
        doc.update(update.get("$set", {}))
        return type("Result", (), {"matched_count": 1})()


class Database:
    def __init__(self):
        self.collections = {}

    def get(self, name):
        return self.collections.setdefault(name, Collection())


def event(index, *, ip="198.51.100.25", account=None, outcome="failure", offset=0):
    return {
        "source_record_id": f"record-{index}",
        "event_id": f"source-event-{index}",
        "event_time": (datetime.now(timezone.utc) - timedelta(seconds=offset)).isoformat(),
        "account": account or f"account-{index % 6}",
        "source_ip": ip,
        "login_outcome": outcome,
    }


@pytest.fixture
def workflow(monkeypatch, tmp_path):
    database = Database()
    monkeypatch.setattr(credential_module, "get_collection", database.get)
    credential_service = CredentialStuffingService()
    credential_service._get_model = lambda: None
    monkeypatch.setattr(credential_module, "get_credential_stuffing_service", lambda: credential_service)
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    service = PhishingInvestigationService(store=store)
    return service, database


def test_credential_import_reuses_detector_and_shared_case_lifecycle(workflow):
    service, _database = workflow
    records = [event(index, offset=index * 10) for index in range(12)]
    result, idempotent = service.import_batch({"schema_version": "1.0", "import_id": "cred-import-1", "source": "synthetic-idp", "provenance": {"fixture": "test"}, "records": records}, {"id": "a1", "email": "analyst@example.com", "role": "analyst"}, event_kind="credential_login")
    assert idempotent is False
    assert result["event_kind"] == "credential_login"
    assert result["summary"]["completed"] + result["summary"]["duplicate"] == 12
    assert result["summary"]["duplicate"] >= 1
    case_id = next(item["case_id"] for item in result["records"] if item.get("case_id"))
    case = service.get(case_id)
    assert case["case_type"] == "credential_stuffing"
    assert case["detection"]["mode"] == "fallback_rule_based"
    assert case["evidence"]["observed_facts"]["failed_attempts_from_ip"] >= 10
    assert "do not confirm account compromise" in case["evidence"]["limitations"][0].lower()

    repeated, repeated_idempotent = service.import_batch({"schema_version": "1.0", "import_id": "cred-import-1", "source": "synthetic-idp", "provenance": {"fixture": "test"}, "records": records}, {"id": "a1", "email": "analyst@example.com", "role": "analyst"}, event_kind="credential_login")
    assert repeated_idempotent is True
    assert repeated["records"] == result["records"]


def test_credential_import_changed_payload_conflicts_and_secrets_are_rejected(workflow):
    service, _database = workflow
    actor = {"id": "a1", "email": "analyst@example.com", "role": "analyst"}
    payload = {"schema_version": "1.0", "import_id": "cred-import-2", "source": "synthetic-idp", "records": [event(1)]}
    service.import_batch(payload, actor, event_kind="credential_login")
    changed = {**payload, "records": [{**event(1), "source_ip": "203.0.113.7"}]}
    with pytest.raises(investigation_module.EventConflict):
        service.import_batch(changed, actor, event_kind="credential_login")
    with pytest.raises(ValueError):
        service.submit_credential({**event(2), "password": "must-not-be-accepted"}, actor)

    changed_event = {**event(1), "source_ip": "203.0.113.7"}
    changed_import, _ = service.import_batch(
        {"schema_version": "1.0", "import_id": "cred-import-2b", "source": "synthetic-idp", "records": [changed_event]},
        actor,
        event_kind="credential_login",
    )
    assert changed_import["summary"]["conflict"] == 1
    assert changed_import["records"][0]["outcome"] == "conflict"


def test_credential_case_keeps_classification_approval_and_report_separate(workflow, monkeypatch, tmp_path):
    service, _database = workflow
    actor = {"id": "a1", "email": "analyst@example.com", "role": "analyst"}
    records = [event(index, offset=index * 10) for index in range(12)]
    imported, _ = service.import_batch({"schema_version": "1.0", "import_id": "cred-import-3", "source": "synthetic-idp", "records": records}, actor, event_kind="credential_login")
    case_id = next(item["case_id"] for item in imported["records"] if item.get("case_id"))
    classified = service.decide(case_id, "true_positive", "Suspicious failed-login episode", actor)
    assert classified["response"]["status"] == "proposed"
    approved = service.approve_response(case_id, True, actor, expected_proposal_version=1)
    assert approved["response"]["status"] == "approved"
    completed = service.execute_response(case_id, actor)
    assert completed["response"]["status"] == "simulated_completed"
    assert completed["response"]["execution"]["real_enforcement"] is False

    monkeypatch.setenv("INCIDENT_REPORTS_DIR", str(tmp_path / "reports"))
    report = service.generate_report(case_id, actor)
    assert report["report"]["status"] == "generated"
    assert report["report"]["report_id"]
    assert service.generate_report(case_id, actor)["report"]["report_id"] == report["report"]["report_id"]


def test_exact_frontend_batch_payload_is_authenticated_and_secret_rejected(workflow, monkeypatch):
    service, _database = workflow
    monkeypatch.setattr(credential_routes, "get_phishing_investigation_service", lambda: service)
    actor = {"id": "a1", "email": "analyst@example.com", "role": "analyst"}
    app.dependency_overrides[auth_routes.get_current_user] = lambda: actor
    payload = {"schema_version": "1.0", "import_id": "frontend-credential-1", "source": "synthetic-idp", "provenance": {"fixture": "ui"}, "records": [event(i, offset=i * 10) for i in range(12)]}
    try:
        response = TestClient(app).post("/api/v1/credential-stuffing/investigations/import", json=payload)
        assert response.status_code == 201, response.text
        assert response.json()["contract"] == "credential-login-1.0"
        secret_response = TestClient(app).post("/api/v1/credential-stuffing/investigations/import", json={**payload, "import_id": "secret-rejected", "records": [{**event(1), "password": "never"}]})
        assert secret_response.status_code == 422
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)

from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import credential_stuffing as credential_routes
from main import app
from services import credential_stuffing_service as service_module
from services.credential_stuffing_service import CredentialStuffingService


class _Cursor:
    def __init__(self, records):
        self.records = list(records)

    def sort(self, field, direction):
        self.records.sort(key=lambda item: item.get(field) or datetime.min, reverse=direction < 0)
        return self

    def limit(self, count):
        self.records = self.records[:count]
        return self

    def __iter__(self):
        return iter(self.records)


class _Collection:
    def __init__(self):
        self.records = []

    def create_index(self, *_args, **_kwargs):
        return "idx"

    def insert_one(self, document):
        self.records.append(document.copy())
        return type("Insert", (), {"inserted_id": document.get("alert_id")})()

    def find(self, query=None):
        query = query or {}
        return _Cursor([
            item for item in self.records
            if all(item.get(key) == value for key, value in query.items() if not isinstance(value, dict))
        ])

    def find_one(self, query):
        return next(iter(self.find(query)), None)

    def update_one(self, query, update, upsert=False):
        record = self.find_one(query)
        if record is None and upsert:
            record = dict(query)
            self.records.append(record)
        if record is not None:
            record.update(update.get("$set", {}))


class _Database:
    def __init__(self):
        self.collections = {}

    def get(self, name):
        return self.collections.setdefault(name, _Collection())


@pytest.fixture
def demo_service(monkeypatch):
    database = _Database()
    monkeypatch.setattr(service_module, "get_collection", database.get)
    service = CredentialStuffingService()
    return service, database


def test_normal_scenario_is_safe_and_suspicious_scenario_has_rule_evidence(demo_service):
    service, database = demo_service

    normal = service.run_demo_scenario("normal-login-activity", "v1", "admin@example.com")
    assert normal["investigation"]["event_count"] == 4
    assert normal["alert_ids"] == []
    assert normal["investigation"]["triggered_rules"] == []

    suspicious = service.run_demo_scenario("suspicious-multi-account", "v1", "admin@example.com")
    assert suspicious["investigation"]["event_count"] == 12
    assert suspicious["investigation"]["account_count"] == 6
    assert suspicious["alert_ids"]
    assert any("failed attempts" in rule for rule in suspicious["investigation"]["triggered_rules"])
    assert suspicious["detection_source"] == "fallback_rule_based"
    suspicious_events = [item for item in database.get("credential_login_events").records if item.get("run_id") == suspicious["run_id"]]
    assert len(suspicious_events) == 12


def test_feedback_pdf_and_reload_keep_alert_run_identity(demo_service, monkeypatch, tmp_path):
    service, _database = demo_service
    run = service.run_demo_scenario("suspicious-multi-account", "v1", "admin@example.com")
    alert_id = run["selected_alert_id"]

    feedback = service.submit_feedback(alert_id, "true_positive", analyst="admin@example.com")
    assert feedback["alert_id"] == alert_id
    restored = service.get_demo_run(run["run_id"])
    assert restored["run"]["run_id"] == run["run_id"]
    assert restored["alert"]["alert_id"] == alert_id
    assert restored["alert"]["feedback"] == "true_positive"

    monkeypatch.setattr(service_module, "REPORTS_DIR", tmp_path)
    path = service.generate_alert_pdf_report(alert_id)
    assert path.exists()
    report = service._collection(service_module.REPORTS_COLLECTION).find_one({"report_id": f"CREP-{alert_id}"})
    assert report["alert_id"] == alert_id
    assert report["run_id"] == run["run_id"]


def test_credential_routes_require_authentication_and_allow_authenticated_preview(monkeypatch):
    service = CredentialStuffingService()
    monkeypatch.setattr(credential_routes, "get_credential_stuffing_service", lambda: service)
    client = TestClient(app)
    app.dependency_overrides.pop(auth_routes.get_current_user, None)
    assert client.get("/api/v1/credential-stuffing/demo/scenarios").status_code == 401

    app.dependency_overrides[auth_routes.get_current_user] = lambda: {"id": "admin-1", "email": "admin@example.com", "role": "admin"}
    try:
        response = client.get("/api/v1/credential-stuffing/demo/scenarios")
        assert response.status_code == 200
        assert {item["scenario_id"] for item in response.json()["scenarios"]} == {
            "normal-login-activity", "suspicious-multi-account"
        }
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)


def test_ui_demo_run_payload_matches_fastapi_schema(demo_service, monkeypatch):
    service, _database = demo_service
    monkeypatch.setattr(credential_routes, "get_credential_stuffing_service", lambda: service)
    app.dependency_overrides[auth_routes.get_current_user] = lambda: {
        "id": "admin-1", "email": "admin@example.com", "role": "admin"
    }
    try:
        # This is the exact JSON shape emitted by runCredentialStuffingDemo.
        response = TestClient(app).post(
            "/api/v1/credential-stuffing/demo/runs",
            json={"scenario_id": "normal-login-activity", "scenario_version": "v1"},
        )
        assert response.status_code == 200, response.text
        assert response.json()["scenario_version"] == "v1"
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)

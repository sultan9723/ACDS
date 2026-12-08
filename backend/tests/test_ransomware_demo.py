from datetime import datetime

from bson import ObjectId
from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import ransomware as ransomware_routes
from main import app
from services import ransomware_demo_service
from services.ransomware_demo_service import RansomwareDemoService
from services.ransomware_incident_report_service import RansomwareIncidentReportService
from services import ransomware_incident_report_service
from agents.ransomware_detection_agent import RansomwareDetectionAgent


class Cursor:
    def __init__(self, records):
        self.records = list(records)

    def sort(self, *_args):
        self.records.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        return self

    def limit(self, count):
        self.records = self.records[:count]
        return self

    def __iter__(self):
        return iter(self.records)


class Collection:
    def __init__(self):
        self.records = []

    def insert_one(self, document):
        document["_id"] = ObjectId()
        self.records.append(document.copy())

    def find_one(self, query):
        return next((item for item in self.records if all(item.get(k) == v for k, v in query.items())), None)

    def find(self, query=None):
        return Cursor(self.records)


class Orchestrator:
    def process_command(self, command, command_id, source_host):
        suspicious = "vssadmin" in command or "cipher" in command or "mass encryption" in command
        detection = {
            "is_ransomware": suspicious,
            "confidence": 0.9 if suspicious else 0.0,
            "risk_score": 90 if suspicious else 0,
            "model_used": "rule_based",
        }
        return {
            "incident_id": f"INC-{command_id}",
            "command_id": command_id,
            "severity": "HIGH" if suspicious else "LOW",
            "pipeline_results": {
                "detection": detection,
                "explainability": {"behavior_categories": ["mass_encryption"] if suspicious else []},
                "response": {"actions_executed": []},
            },
        }


def test_both_versioned_scenarios_use_detector_and_persist_evidence(monkeypatch):
    collection = Collection()
    monkeypatch.setattr(ransomware_demo_service, "get_collection", lambda _name: collection)
    service = RansomwareDemoService(lambda: Orchestrator(), None)

    ordinary = service.run("ordinary-file-activity", "v1", "admin@example.com")
    suspicious = service.run("suspicious-encryption-like-activity", "v1", "admin@example.com")

    assert ordinary["detection_mode"] == "heuristic"
    assert ordinary["alert_count"] == 0
    assert suspicious["alert_count"] > 0
    assert suspicious["events"][0]["pipeline_results"]["detection"]["model_used"] == "rule_based"
    restored = service.get(suspicious["run_id"])
    assert restored["stage_results"][0]["stages"]["detection"]
    assert restored["response_metadata"]["execution_mode"] == "simulated"
    assert restored["scenario_version"] == "v1"


def test_demo_route_schema_auth_and_missing_run(monkeypatch):
    collection = Collection()
    monkeypatch.setattr(ransomware_demo_service, "get_collection", lambda _name: collection)
    monkeypatch.setattr(ransomware_routes, "get_ransomware_orchestrator_agent", lambda: Orchestrator())
    client = TestClient(app)
    app.dependency_overrides.pop(auth_routes.get_current_user, None)
    assert client.get("/api/v1/ransomware/demo/scenarios").status_code == 401
    assert client.get("/api/v1/ransomware/demo/runs").status_code == 401
    assert client.post("/api/v1/ransomware/demo/runs", json={"scenario_id": "ordinary-file-activity", "scenario_version": "v1"}).status_code == 401
    app.dependency_overrides[auth_routes.get_current_user] = lambda: {"id": "admin-1", "email": "admin@example.com"}
    try:
        response = client.post("/api/v1/ransomware/demo/runs", json={"scenario_id": "ordinary-file-activity", "scenario_version": "v1"})
        assert response.status_code == 200, response.text
        run_id = response.json()["run"]["run_id"]
        assert client.get(f"/api/v1/ransomware/demo/runs/{run_id}").status_code == 200
        assert client.get("/api/v1/ransomware/demo/runs/missing-run").status_code == 404
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)


def test_demo_catalog_run_history_and_matching_pdf_are_json_safe(monkeypatch, tmp_path):
    collection = Collection()
    monkeypatch.setattr(ransomware_demo_service, "get_collection", lambda _name: collection)
    monkeypatch.setattr(ransomware_routes, "get_ransomware_orchestrator_agent", lambda: Orchestrator())
    report_service = RansomwareIncidentReportService(tmp_path)
    monkeypatch.setattr(ransomware_incident_report_service, "get_collection", lambda _name: None)
    monkeypatch.setattr(ransomware_routes, "get_ransomware_incident_report_service", lambda: report_service)
    app.dependency_overrides[auth_routes.get_current_user] = lambda: {"id": "admin-1", "email": "admin@example.com"}
    client = TestClient(app)
    try:
        catalog = client.get("/api/v1/ransomware/demo/scenarios")
        assert catalog.status_code == 200
        assert {item["scenario_id"] for item in catalog.json()["scenarios"]} == {
            "ordinary-file-activity",
            "suspicious-encryption-like-activity",
        }
        ordinary = client.post(
            "/api/v1/ransomware/demo/runs",
            json={"scenario_id": "ordinary-file-activity", "scenario_version": "v1"},
        )
        suspicious = client.post(
            "/api/v1/ransomware/demo/runs",
            json={"scenario_id": "suspicious-encryption-like-activity", "scenario_version": "v1"},
        )
        assert ordinary.status_code == 200 and suspicious.status_code == 200
        assert "_id" not in ordinary.json()["run"]
        suspicious_run = suspicious.json()["run"]
        assert suspicious_run["detection_mode"] == "heuristic"
        assert suspicious_run["events"][0]["pipeline_results"]["detection"]["model_used"] == "rule_based"

        collection.records.append({
            "_id": ObjectId(),
            "run_id": "RAN-DEMO-NESTED",
            "created_at": datetime.now().isoformat(),
            "events": [{"pipeline_results": {"nested_id": ObjectId()}}],
        })
        detail = client.get(f"/api/v1/ransomware/demo/runs/{suspicious_run['run_id']}")
        assert detail.status_code == 200
        assert "_id" not in detail.json()["run"]

        event = suspicious_run["events"][0]
        generated = client.post(
            "/api/v1/ransomware/reports/generate",
            json={"detection_result": event, "report_type": "technical"},
        )
        assert generated.status_code == 200
        report = generated.json()["report"]
        assert report["incident_id"] == event["incident_id"]
        downloaded = client.get(f"/api/v1/ransomware/reports/{report['report_id']}/download")
        assert downloaded.status_code == 200
        assert downloaded.content.startswith(b"%PDF")
        assert client.get("/api/v1/ransomware/reports/missing/download").status_code == 404

        history = client.get("/api/v1/ransomware/demo/runs")
        assert history.status_code == 200
        assert all("_id" not in run for run in history.json()["runs"])
        nested = next(run for run in history.json()["runs"] if run["run_id"] == "RAN-DEMO-NESTED")
        nested_id = collection.records[-1]["events"][0]["pipeline_results"]["nested_id"]
        assert nested["events"][0]["pipeline_results"]["nested_id"] == str(nested_id)
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)


def test_report_matches_historical_incident(tmp_path):
    service = RansomwareIncidentReportService(tmp_path)
    result = Orchestrator().process_command("vssadmin delete shadows /all", "cmd-1", "ACDS-DEMO-HOST")
    report = service.generate_report(result, requested_by="admin@example.com")
    assert report["incident_id"] == result["incident_id"]
    assert service.get_report_path(report["report_id"]).exists()


def test_missing_ransomware_model_is_reported_as_heuristic():
    agent = RansomwareDetectionAgent()
    result = agent.analyze("ordinary document save operation", "model-check")
    assert agent.is_model_loaded() is False
    assert result["model_used"] == "rule_based"

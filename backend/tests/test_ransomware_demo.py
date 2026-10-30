from datetime import datetime

from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import ransomware as ransomware_routes
from main import app
from services import ransomware_demo_service
from services.ransomware_demo_service import RansomwareDemoService
from services.ransomware_incident_report_service import RansomwareIncidentReportService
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

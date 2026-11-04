from datetime import datetime, timezone

from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import ransomware as ransomware_routes
from api.routes import threats
from main import app
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from services import incident_report_generator as report_module
from services.incident_report_generator import IncidentReportGenerator


def _payload(import_id="ransomware-import-1", command="vssadmin delete shadows /all /quiet"):
    return {
        "schema_version": "1.0",
        "import_id": import_id,
        "source": "synthetic-edr",
        "provenance": {"fixture": "ransomware-workflow"},
        "records": [{
            "source_record_id": "telemetry-1",
            "event_id": "telemetry-1",
            "event_time": datetime.now(timezone.utc).isoformat(),
            "host_id": "host-1",
            "process_id": "proc-1",
            "process_name": "powershell.exe",
            "user": "synthetic-user",
            "command": command,
            "behavior": {"file_operations": "simulated"},
            "observed_evidence": ["synthetic marker"],
        }],
    }


def test_authenticated_ransomware_import_uses_shared_case_lifecycle(monkeypatch, tmp_path):
    actor = {"id": "analyst-1", "email": "analyst@example.test", "role": "analyst", "is_active": True}
    service = PhishingInvestigationService(store=PhishingInvestigationStore(path=str(tmp_path / "cases.json"), persistence_mode="local"))
    monkeypatch.setattr(ransomware_routes, "get_phishing_investigation_service", lambda: service)
    monkeypatch.setattr(threats, "get_phishing_investigation_service", lambda: service)
    app.dependency_overrides[auth_routes.get_current_user] = lambda: actor
    client = TestClient(app)
    try:
        payload = _payload()
        first = client.post("/api/v1/ransomware/investigations/import", json=payload)
        assert first.status_code == 201, first.text
        imported = first.json()["import"]
        assert imported["event_kind"] == "ransomware_behavior"
        assert imported["summary"]["completed"] == 1
        case_id = imported["records"][0]["case_id"]
        case = client.get(f"/api/v1/threats/investigations/{case_id}")
        assert case.status_code == 200
        assert case.json()["case"]["case_type"] == "ransomware"
        assert case.json()["case"]["detection"]["mode"] in {"heuristic", "model", "unavailable"}
        assert case.json()["case"]["response"]["status"] == "not_proposed"
        assert "response" not in case.json()["case"]["evidence"]["pipeline"]

        duplicate = client.post("/api/v1/ransomware/investigations/import", json=payload)
        assert duplicate.status_code == 201
        assert duplicate.json()["idempotent"] is True
        conflict_payload = _payload(command="ordinary document save operation")
        conflict = client.post("/api/v1/ransomware/investigations/import", json=conflict_payload)
        assert conflict.status_code == 409

        decision = client.post(f"/api/v1/threats/investigations/{case_id}/decision", json={"decision": "true_positive", "notes": "Synthetic telemetry review"})
        assert decision.status_code == 200, decision.text
        assert decision.json()["case"]["response"]["status"] == "proposed"
        approval = client.post(f"/api/v1/threats/investigations/{case_id}/response/approval", json={"approved": True, "expected_proposal_version": 1})
        assert approval.status_code == 200, approval.text
        execution = client.post(f"/api/v1/threats/investigations/{case_id}/response/execute")
        assert execution.status_code == 200, execution.text
        assert execution.json()["case"]["response"]["execution"]["execution_mode"] == "simulated"
        generator = IncidentReportGenerator(str(tmp_path / "reports"))
        monkeypatch.setattr(report_module, "get_incident_report_generator", lambda: generator)
        generated = client.post(f"/api/v1/threats/investigations/{case_id}/report")
        assert generated.status_code == 200, generated.text
        assert generated.json()["report"]["report_id"] == f"RPT-PHISHING-{case_id}"
        downloaded = client.get(f"/api/v1/threats/investigations/{case_id}/report/download")
        assert downloaded.status_code == 200
        assert downloaded.content.startswith(b"%PDF")
        assert client.get("/api/v1/threats/investigations/missing-case").status_code == 404
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)


def test_ransomware_import_rejects_unknown_fields_and_unauthenticated(monkeypatch):
    client = TestClient(app)
    assert client.post("/api/v1/ransomware/investigations/import", json={}).status_code == 401
    actor = {"id": "user-1", "email": "user@example.test", "role": "user", "is_active": True}
    app.dependency_overrides[auth_routes.get_current_user] = lambda: actor
    try:
        response = client.post("/api/v1/ransomware/investigations/import", json={**_payload(), "password": "must-not-be-accepted"})
        assert response.status_code == 403
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)

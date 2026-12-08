"""Real inference and PDF acceptance with isolated local storage, not Mongo/browser E2E."""

from pathlib import Path

from fastapi.testclient import TestClient

from main import app
from api.routes import threats, reports
from agents.orchestrator_agent import OrchestratorAgent
from agents.detection_agent import DetectionAgent
from agents.explainability_agent import ExplainabilityAgent
from agents import response_agent
from services import phishing_repository, phishing_test_run_service, phishing_review_service
from services.phishing_local_store import PhishingLocalStore
from services.incident_report_generator import IncidentReportGenerator


def test_real_model_scan_review_pdf_and_local_reload(tmp_path, monkeypatch):
    store_path = tmp_path / "phishing.json"
    store = PhishingLocalStore(str(store_path))
    monkeypatch.setattr(phishing_repository, "get_collection", None)
    monkeypatch.setattr(phishing_repository, "get_phishing_local_store", lambda: store)
    repository = phishing_repository.PhishingRepository()
    monkeypatch.setattr(phishing_test_run_service, "get_phishing_repository", lambda: repository)
    monkeypatch.setattr(phishing_review_service, "get_phishing_repository", lambda: repository)
    monkeypatch.setattr(response_agent, "QUARANTINE_FOLDER", str(tmp_path / "quarantine"))
    monkeypatch.setattr(response_agent, "BLOCKED_SENDERS_FILE", str(tmp_path / "blocked.json"))
    orchestrator = OrchestratorAgent(str(tmp_path / "incidents.json"))
    orchestrator._detection_agent = DetectionAgent()
    assert orchestrator._detection_agent.model is not None, "Acceptance requires the real model"
    orchestrator._explainability_agent = ExplainabilityAgent()
    orchestrator._response_agent = response_agent.ResponseAgent()
    generator = IncidentReportGenerator(str(tmp_path / "reports"))
    monkeypatch.setattr(phishing_test_run_service, "get_orchestrator_agent", lambda: orchestrator)
    monkeypatch.setattr(phishing_test_run_service, "get_incident_report_generator", lambda: generator)
    service = phishing_test_run_service.PhishingTestRunService()
    review_service = phishing_review_service.PhishingReviewService()
    monkeypatch.setattr(threats, "get_phishing_test_run_service", lambda: service)
    monkeypatch.setattr(threats, "get_phishing_review_service", lambda: review_service)
    monkeypatch.setattr(reports, "get_incident_report_generator", lambda: generator)

    app.dependency_overrides[threats.get_current_user] = lambda: {"id": "acceptance-admin", "email": "acceptance@example.test", "role": "admin"}
    try:
        client = TestClient(app)
        response = client.post("/api/v1/threats/phishing/test-run", json={"count": 5, "seed": 7})
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["success"] is True, result
        assert result["summary"]["failed"] == 0, result
        assert len(result["results"]) == 5
        assert all(item["pipeline_results"]["detection"]["model_used"] for item in result["results"])
        assert all(item["lifecycle_trace"]["stages"][0]["metadata"]["method"] == "ml_model"
                   for item in result["results"])
        incident = next(item for item in result["results"] if item["is_phishing"])
        report_id = incident["report_id"]
        assert report_id
        pdf = client.get(f"/api/v1/reports/incidents/{report_id}/download")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")
        review = client.post("/api/v1/threats/phishing/review", json={
            "scan_id": incident["scan_id"], "verdict": "true_positive", "analyst": "Acceptance test"
        })
        assert review.status_code == 200, review.text
        assert review.json()["success"] is True

        # Re-create storage objects to verify disk reload; this is not a Docker restart.
        reloaded_store = PhishingLocalStore(str(store_path))
        monkeypatch.setattr(phishing_repository, "get_phishing_local_store", lambda: reloaded_store)
        reloaded_repository = phishing_repository.PhishingRepository()
        assert reloaded_repository.get_scan(incident["scan_id"])["analyst_verdict"] == "true_positive"
        reloaded_reports = IncidentReportGenerator(str(tmp_path / "reports"))
        assert Path(reloaded_reports.get_report_filepath(report_id)).read_bytes().startswith(b"%PDF-")
    finally:
        app.dependency_overrides.clear()

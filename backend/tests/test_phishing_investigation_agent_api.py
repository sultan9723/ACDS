from fastapi.testclient import TestClient

from api.routes import threats
from main import app
from services.phishing_investigation_agent import LocalInferenceProvider, PhishingInvestigationAgent
from services.phishing_investigation_service import PhishingInvestigationStore


ACTOR = {"id": "analyst-api", "email": "analyst-api@example.test", "role": "analyst"}


def _case():
    return {
        "case_id": "case-api-agent",
        "event": {"event_id": "api-agent-event", "source": "test", "sender": "sender@example.test", "subject": "Subject", "content": "untrusted"},
        "detection": {"status": "completed", "is_phishing": False, "severity": "LOW", "mode": "heuristic", "detector_version": "test"},
        "evidence": {"items": ["No indicators"], "explanation": "Test evidence"},
        "status": "detected", "assignment_version": 0, "decision_history": [], "created_at": "2026-01-01T00:00:00+00:00", "updated_at": "2026-01-01T00:00:00+00:00",
    }


def test_assistant_route_requires_authentication():
    response = TestClient(app).post("/api/v1/threats/investigations/case-api-agent/assistant/runs", json={})
    assert response.status_code == 401


def test_assistant_route_returns_explicit_provider_unavailable(monkeypatch, tmp_path):
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    store.save_new(_case())
    before = store.get("case-api-agent")
    monkeypatch.setattr(threats, "get_phishing_investigation_agent", lambda: PhishingInvestigationAgent(store=store, provider=LocalInferenceProvider()))
    app.dependency_overrides[threats.get_current_user] = lambda: ACTOR
    try:
        response = TestClient(app).post("/api/v1/threats/investigations/case-api-agent/assistant/runs", json={"request_key": "api-unavailable"})
        assert response.status_code == 200, response.text
        assert response.json()["run"]["status"] == "failed"
        assert response.json()["run"]["failure_code"] == "provider_unavailable"
        assert store.get("case-api-agent") == before
    finally:
        app.dependency_overrides.clear()

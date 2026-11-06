"""Focused security acceptance for the authenticated phishing SOC slice."""

from pathlib import Path
from datetime import datetime, timedelta, timezone
import base64
import re
import zlib

import pytest
import jwt
from fastapi import HTTPException
from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import reports, threats
from main import app
from services import phishing_investigation_service as investigation_module
from services.incident_report_generator import IncidentReportGenerator


def _actor(role="admin"):
    return {"id": f"{role}-security", "email": f"{role}@security.test", "role": role, "is_active": True}


def _extract_report_text(path):
    chunks = []
    for match in re.finditer(rb"stream\r?\n(.*?)~>endstream", Path(path).read_bytes(), re.S):
        try:
            encoded = match.group(1) + b"~>"
            chunks.append(zlib.decompress(base64.a85decode(encoded, adobe=True)).decode("latin-1"))
        except (ValueError, zlib.error, UnicodeDecodeError):
            continue
    return "\n".join(chunks)


@pytest.fixture()
def isolated_service(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    orchestrator_type = type("Orchestrator", (), {
        "detection_agent": type("Detector", (), {"VERSION": "security-test"})(),
        "process_email": lambda self, content, email_id, include_response=False: {"pipeline_results": {"detection": {"status": "completed", "is_phishing": True, "confidence": 0.9, "risk_score": 90, "severity": "HIGH", "model_used": False}, "explainability": {"evidence": ["synthetic indicator"], "explanation": "synthetic"}}},
    })
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=orchestrator_type)
    monkeypatch.setattr(threats, "get_phishing_investigation_service", lambda: service)
    return service


class StreamOnlyRequest:
    """Request double with no Content-Length header; only stream() exists."""

    def __init__(self, chunks):
        self.chunks = chunks

    async def stream(self):
        for chunk in self.chunks:
            yield chunk


def test_import_limit_is_enforced_while_streaming_without_content_length(monkeypatch):
    request = StreamOnlyRequest([b"{" + b"x" * (investigation_module.MAX_IMPORT_BYTES + 1)])
    with pytest.raises(HTTPException) as error:
        import asyncio
        asyncio.run(threats.import_phishing_investigations(request, _actor("admin")))
    assert error.value.status_code == 413


def test_missing_invalid_expired_and_inactive_tokens_are_rejected(monkeypatch):
    monkeypatch.setattr(auth_routes, "USE_DATABASE", False)
    auth_routes.users_db.clear()
    client = TestClient(app)
    try:
        assert client.get("/api/v1/threats/investigations").status_code == 401
        assert client.get("/api/v1/threats/investigations", headers={"Authorization": "Bearer invalid"}).status_code == 401
        expired = jwt.encode({"email": "expired@security.test", "exp": datetime.now(timezone.utc) - timedelta(minutes=1)}, auth_routes.JWT_SECRET_KEY, algorithm=auth_routes.JWT_ALGORITHM)
        assert client.get("/api/v1/threats/investigations", headers={"Authorization": f"Bearer {expired}"}).status_code == 401
        auth_routes.users_db["inactive@security.test"] = {"id": "inactive", "email": "inactive@security.test", "role": "analyst", "is_active": False}
        token, _, _ = auth_routes.create_token("inactive", "inactive@security.test", "analyst")
        assert client.get("/api/v1/threats/investigations", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    finally:
        auth_routes.users_db.clear()


def test_token_actor_fields_cannot_override_authenticated_identity(isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: _actor("analyst")
    try:
        response = TestClient(app).post(
            "/api/v1/threats/investigations",
            json={"event_id": "security-actor", "content": "verify account", "actor": {"id": "forged-admin"}, "role": "admin"},
        )
        assert response.status_code == 201, response.text
        assert response.json()["case"]["owner"]["user_id"] == "analyst-security"
        assert response.json()["case"]["owner"]["role"] == "analyst"
    finally:
        app.dependency_overrides.clear()


def test_single_org_shared_case_read_but_restricted_operations(isolated_service):
    """The one-organization boundary shares case visibility, not operations."""
    app.dependency_overrides[threats.get_current_user] = lambda: _actor("user")
    client = TestClient(app)
    try:
        created = client.post("/api/v1/threats/investigations", json={"event_id": "security-role", "content": "synthetic"})
        assert created.status_code == 201, created.text
        case_id = created.json()["case"]["case_id"]
        assert client.get("/api/v1/threats/investigations").status_code == 200
        assert client.get(f"/api/v1/threats/investigations/{case_id}").status_code == 200
        assert client.post("/api/v1/threats/investigations/import", json={"schema_version": "1.0", "source": "synthetic", "records": []}).status_code == 403
        assert client.post(f"/api/v1/threats/investigations/{case_id}/assignment", json={"assignee_id": "analyst-security", "expected_assignment_version": 0}).status_code == 403
        assert client.post(f"/api/v1/threats/investigations/{case_id}/response/approval", json={"approved": True}).status_code == 403
        assert client.post(f"/api/v1/threats/investigations/{case_id}/response/execute").status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_approval_binds_to_proposal_hash_and_version(isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: _actor("analyst")
    client = TestClient(app)
    try:
        created = client.post("/api/v1/threats/investigations", json={"event_id": "security-proposal", "content": "verify account"}).json()["case"]
        decision_response = client.post(f"/api/v1/threats/investigations/{created['case_id']}/decision", json={"decision": "true_positive"})
        assert decision_response.status_code == 200, decision_response.text
        decided = decision_response.json()["case"]
        version = decided["response"]["proposal_version"]
        approved = client.post(f"/api/v1/threats/investigations/{created['case_id']}/response/approval", json={"approved": True, "expected_proposal_version": version})
        assert approved.status_code == 200, approved.text

        stored = isolated_service.store._read_local()
        stored["cases"][0]["response"]["proposed_actions"].append("changed_after_approval")
        isolated_service.store._write_local(stored)
        execution = client.post(f"/api/v1/threats/investigations/{created['case_id']}/response/execute")
        assert execution.status_code == 409
        assert "proposal changed" in execution.json()["detail"]
    finally:
        app.dependency_overrides.clear()


def test_report_download_requires_role_and_stays_inside_report_root(tmp_path, monkeypatch):
    generator = IncidentReportGenerator(str(tmp_path / "reports"))
    report_file = Path(generator.reports_dir) / "incident_report_security.pdf"
    report_file.write_bytes(b"%PDF-1.4 synthetic")
    generator._reports_metadata = [{"report_id": "report-security", "threat_id": "case-security", "filename": report_file.name, "filepath": str(report_file)}]
    monkeypatch.setattr(reports, "get_incident_report_generator", lambda: generator)
    client = TestClient(app)
    try:
        assert client.get("/api/v1/reports/incidents/report-security/download").status_code == 401
        app.dependency_overrides[reports.get_current_user] = lambda: _actor("user")
        assert client.get("/api/v1/reports/incidents/report-security/download").status_code == 403
        app.dependency_overrides[reports.get_current_user] = lambda: _actor("analyst")
        assert client.get("/api/v1/reports/incidents/report-security/download").status_code == 200
        generator._reports_metadata[0]["filepath"] = str(tmp_path / "outside.pdf")
        assert client.get("/api/v1/reports/incidents/report-security/download").status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_investigation_report_is_idempotent_associated_and_retryable(isolated_service, tmp_path, monkeypatch):
    generator = IncidentReportGenerator(str(tmp_path / "reports"))
    actor = _actor("admin")
    created = isolated_service.submit(
        {"event_id": "report-case", "content": "verify account", "subject": "Synthetic report", "sender": "sender@example.test"},
        actor,
    )
    case_id = created["case_id"]
    decided = isolated_service.decide(case_id, "true_positive", "Synthetic decision", actor)
    approved = isolated_service.approve_response(case_id, True, actor, expected_proposal_version=decided["response"]["proposal_version"])
    completed = isolated_service.execute_response(case_id, actor)
    original_response = completed["response"].copy()
    monkeypatch.setattr("services.incident_report_generator.get_incident_report_generator", lambda: generator)

    def fail_once(*_args, **_kwargs):
        return None

    monkeypatch.setattr(generator, "generate_incident_report", fail_once)
    with pytest.raises(RuntimeError, match="no report"):
        isolated_service.generate_report(case_id, actor)
    failed = isolated_service.get(case_id)
    assert failed["report"]["status"] == "failed"
    assert failed["response"] == original_response

    monkeypatch.setattr(generator, "generate_incident_report", IncidentReportGenerator.generate_incident_report.__get__(generator))
    generated = isolated_service.generate_report(case_id, actor)
    report_id = generated["report_id"]
    assert generated["report"]["status"] == "generated"
    assert generated["report"]["case_version"]
    assert generated["response"] == original_response
    assert isolated_service.generate_report(case_id, actor)["report_id"] == report_id

    app.dependency_overrides[threats.get_current_user] = lambda: actor
    client = TestClient(app)
    try:
        assert client.get(f"/api/v1/threats/investigations/{case_id}/report/download").status_code == 200
        app.dependency_overrides[threats.get_current_user] = lambda: _actor("user")
        assert client.get(f"/api/v1/threats/investigations/{case_id}/report/download").status_code == 403
        app.dependency_overrides[threats.get_current_user] = lambda: actor
        other = isolated_service.submit({"event_id": "report-other", "content": "ordinary"}, actor)
        stored = isolated_service.store._read_local()
        target = next(item for item in stored["cases"] if item["case_id"] == other["case_id"])
        target["report_id"] = report_id
        target["report"] = generated["report"]
        isolated_service.store._write_local(stored)
        assert client.get(f"/api/v1/threats/investigations/{other['case_id']}/report/download").status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_report_regeneration_uses_latest_decision_and_simulated_response(isolated_service, tmp_path, monkeypatch):
    """A completed decision/response must invalidate the earlier PDF snapshot."""
    generator = IncidentReportGenerator(str(tmp_path / "reports"))
    actor = _actor("admin")
    monkeypatch.setattr("services.incident_report_generator.get_incident_report_generator", lambda: generator)

    created = isolated_service.submit(
        {"event_id": "report-refresh", "content": "verify account", "subject": "Synthetic refresh", "sender": "sender@example.test"},
        actor,
    )
    case_id = created["case_id"]
    initial = isolated_service.generate_report(case_id, actor)
    initial_path = generator.get_report_filepath(initial["report_id"])
    initial_text = _extract_report_text(initial_path)
    initial_version = initial["report"]["case_version"]

    decided = isolated_service.decide(case_id, "true_positive", "Synthetic decision", actor)
    approved = isolated_service.approve_response(
        case_id,
        True,
        actor,
        expected_proposal_version=decided["response"]["proposal_version"],
    )
    completed = isolated_service.execute_response(case_id, actor)
    refreshed = isolated_service.generate_report(case_id, actor)
    refreshed_path = generator.get_report_filepath(refreshed["report_id"])
    refreshed_text = _extract_report_text(refreshed_path)

    assert refreshed["report"]["report_id"] == initial["report"]["report_id"]
    assert refreshed["report"]["case_version"] != initial_version
    assert refreshed["decision_history"][-1]["decision"] == "true_positive"
    assert completed["response"]["status"] == "simulated_completed"
    assert "true_positive" not in initial_text
    assert "true_positive" in refreshed_text
    assert "simulated_completed" in refreshed_text

    repeated = isolated_service.generate_report(case_id, actor)
    assert repeated["report"]["report_id"] == refreshed["report"]["report_id"]
    assert Path(refreshed_path).read_bytes() == Path(generator.get_report_filepath(repeated["report_id"])).read_bytes()

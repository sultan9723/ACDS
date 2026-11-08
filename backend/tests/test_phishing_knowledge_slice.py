import copy

import pytest
from fastapi.testclient import TestClient

from api.routes import threats
from main import app
from services.phishing_investigation_agent import PhishingInvestigationAgent
from services.phishing_investigation_service import PhishingInvestigationStore, StateConflict
from services.phishing_knowledge_service import PhishingKnowledgeService


ADMIN = {"id": "admin-knowledge", "email": "admin-knowledge@example.test", "role": "admin"}
ANALYST = {"id": "analyst-knowledge", "email": "analyst-knowledge@example.test", "role": "analyst"}
RUNBOOK_ID = "synthetic-phishing-account-verification"


def case_payload(severity="HIGH"):
    return {
        "case_id": "case-knowledge-1",
        "schema_version": "1.0",
        "case_type": "phishing",
        "event": {"event_id": "event-knowledge-1", "source": "synthetic", "sender": "sender@example.test", "subject": "Verify account", "content": "untrusted content"},
        "detection": {"status": "completed", "is_phishing": True, "severity": severity, "mode": "heuristic", "detector_version": "test"},
        "evidence": {"items": ["Synthetic suspicious URL"], "explanation": "Synthetic evidence"},
        "status": "detected",
        "assignment_version": 0,
        "decision_history": [],
        "created_at": "2026-11-09T00:00:00+00:00",
        "updated_at": "2026-11-09T00:00:00+00:00",
    }


def runbook_payload(label="v1"):
    return {
        "title": f"Synthetic phishing triage {label}",
        "source": {"type": "synthetic", "name": "Knowledge slice test", "reference": label},
        "review_date": "2027-05-09",
        "applicability": {"case_type": "phishing", "severities": ["HIGH", "CRITICAL"], "detector_statuses": ["completed"]},
        "guidance": [{"step_id": "review", "text": f"Review bounded synthetic evidence for {label}."}],
    }


class FakeProvider:
    name = "scripted"
    version = "knowledge-test-1"

    def __init__(self, replies):
        self.replies = list(replies)

    def complete(self, _request, _timeout_seconds):
        return self.replies.pop(0)


def local_services(tmp_path, severity="HIGH"):
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    store.save_new(case_payload(severity))
    knowledge = PhishingKnowledgeService(store)
    version = knowledge.create_version(RUNBOOK_ID, runbook_payload(), ADMIN)
    approved = knowledge.publish(RUNBOOK_ID, version["version"], ADMIN)
    return store, knowledge, approved


def test_scripted_approved_lookup_persists_separate_citation_without_case_mutation(tmp_path):
    store, knowledge, approved = local_services(tmp_path)
    reference = f"runbook:{RUNBOOK_ID}:v{approved['version']}"
    provider = FakeProvider([
        {"type": "tool_call", "tool": "lookup_phishing_runbook", "arguments": {}},
        {"type": "terminal", "status": "completed", "summary": "Use approved guidance while reviewing evidence.", "findings": [{"text": "Follow the approved synthetic runbook", "guidance_ref": reference, "guidance_step_id": "review"}], "evidence_refs": [], "guidance_refs": [reference], "uncertainties": []},
    ])
    before = copy.deepcopy(store.get("case-knowledge-1"))
    agent = PhishingInvestigationAgent(store=store, provider=provider, knowledge_service=knowledge)
    run = agent.start("case-knowledge-1", ANALYST, "approved-lookup")
    result = agent.run(run["run_id"], ANALYST)

    assert result["status"] == "completed"
    assert result["evidence_refs"] == []
    assert result["knowledge_citations"] == [{"runbook_id": RUNBOOK_ID, "version": 1, "reference": reference}]
    assert result["tool_calls"][0]["guidance_refs"] == [reference]
    assert result["decision_summary"]["guidance_refs"] == [reference]
    assert store.get("case-knowledge-1") == before


def test_scripted_out_of_scope_lookup_returns_no_guidance(tmp_path):
    store, knowledge, _ = local_services(tmp_path, severity="LOW")
    provider = FakeProvider([
        {"type": "tool_call", "tool": "lookup_phishing_runbook", "arguments": {}},
        {"type": "terminal", "status": "awaiting_review", "summary": "No approved applicable guidance was available.", "findings": [], "evidence_refs": [], "guidance_refs": [], "uncertainties": ["No applicable runbook"]},
    ])
    agent = PhishingInvestigationAgent(store=store, provider=provider, knowledge_service=knowledge)
    result = agent.run(agent.start("case-knowledge-1", ANALYST, "denied-lookup")["run_id"], ANALYST)
    assert result["status"] == "awaiting_review"
    assert result["knowledge_citations"] == []
    assert result["tool_calls"][0]["status"] == "not_found"
    assert result["tool_calls"][0]["error_code"] == "no_approved_applicable_runbook"


def test_scripted_model_cannot_cite_runbook_it_was_not_given(tmp_path):
    store, knowledge, _ = local_services(tmp_path)
    provider = FakeProvider([{"type": "terminal", "status": "completed", "summary": "Unsupported guidance", "findings": [], "evidence_refs": [], "guidance_refs": [f"runbook:{RUNBOOK_ID}:v999"], "uncertainties": []}])
    agent = PhishingInvestigationAgent(store=store, provider=provider, knowledge_service=knowledge)
    result = agent.run(agent.start("case-knowledge-1", ANALYST, "invalid-citation")["run_id"], ANALYST)
    assert result["status"] == "awaiting_review"
    assert result["failure_code"] == "unknown_knowledge_reference"
    assert result["knowledge_citations"] == []


def test_version_replacement_keeps_historical_approved_content_resolvable(tmp_path):
    store, knowledge, first = local_services(tmp_path)
    second_draft = knowledge.create_version(RUNBOOK_ID, runbook_payload("v2"), ANALYST)
    assert knowledge.lookup_current(store.get("case-knowledge-1"), ANALYST)["version"] == first["version"]
    with pytest.raises(PermissionError):
        knowledge.publish(RUNBOOK_ID, second_draft["version"], ANALYST)
    second = knowledge.publish(RUNBOOK_ID, second_draft["version"], ADMIN)
    assert second["version"] == 2
    assert knowledge.lookup_current(store.get("case-knowledge-1"), ANALYST)["version"] == 2
    historical = knowledge.resolve_historical(RUNBOOK_ID, 1, ANALYST)
    assert historical["version"] == 1
    assert historical["approval_state"] == "retired"
    assert historical["guidance"][0]["text"].endswith("v1.")
    with pytest.raises(StateConflict):
        knowledge.publish(RUNBOOK_ID, 1, ADMIN)


def test_publication_api_uses_token_actor_and_admin_role(monkeypatch, tmp_path):
    store = PhishingInvestigationStore(str(tmp_path / "api-cases.json"), persistence_mode="local")
    knowledge = PhishingKnowledgeService(store)
    monkeypatch.setattr(threats, "get_phishing_knowledge_service", lambda: knowledge)
    client = TestClient(app)
    unauthenticated = client.post(f"/api/v1/threats/knowledge/phishing-runbooks/{RUNBOOK_ID}/versions", json=runbook_payload("unauthenticated"))
    assert unauthenticated.status_code == 401
    app.dependency_overrides[threats.get_current_user] = lambda: ANALYST
    try:
        created = client.post(f"/api/v1/threats/knowledge/phishing-runbooks/{RUNBOOK_ID}/versions", json=runbook_payload("api"))
        assert created.status_code == 201, created.text
        assert created.json()["runbook"]["owner"]["user_id"] == ANALYST["id"]
        denied = client.post(f"/api/v1/threats/knowledge/phishing-runbooks/{RUNBOOK_ID}/versions/1/publish")
        assert denied.status_code == 403
        identity_override = client.post(f"/api/v1/threats/knowledge/phishing-runbooks/{RUNBOOK_ID}/versions", json=runbook_payload("bad") | {"owner": ADMIN})
        assert identity_override.status_code == 422
        app.dependency_overrides[threats.get_current_user] = lambda: ADMIN
        published = client.post(f"/api/v1/threats/knowledge/phishing-runbooks/{RUNBOOK_ID}/versions/1/publish")
        assert published.status_code == 200, published.text
        assert published.json()["runbook"]["approved_by"]["user_id"] == ADMIN["id"]
    finally:
        app.dependency_overrides.clear()


def test_run_bound_historical_citation_route_rejects_uncited_version(monkeypatch, tmp_path):
    store, knowledge, _ = local_services(tmp_path)
    second = knowledge.create_version(RUNBOOK_ID, runbook_payload("v2"), ADMIN)
    knowledge.publish(RUNBOOK_ID, second["version"], ADMIN)
    fake_run = {"run_id": "run-history", "actor_id": ANALYST["id"], "knowledge_citations": [{"runbook_id": RUNBOOK_ID, "version": 1, "reference": f"runbook:{RUNBOOK_ID}:v1"}]}
    fake_agent = type("FakeAgent", (), {"get": lambda self, run_id, actor: fake_run})()
    monkeypatch.setattr(threats, "get_phishing_investigation_agent", lambda: fake_agent)
    monkeypatch.setattr(threats, "get_phishing_knowledge_service", lambda: knowledge)
    app.dependency_overrides[threats.get_current_user] = lambda: ANALYST
    try:
        client = TestClient(app)
        historical = client.get(f"/api/v1/threats/investigations/assistant/runs/run-history/citations/{RUNBOOK_ID}/versions/1")
        assert historical.status_code == 200, historical.text
        assert historical.json()["runbook"]["version"] == 1
        assert historical.json()["runbook"]["approval_state"] == "retired"
        uncited = client.get(f"/api/v1/threats/investigations/assistant/runs/run-history/citations/{RUNBOOK_ID}/versions/2")
        assert uncited.status_code == 404
    finally:
        app.dependency_overrides.clear()

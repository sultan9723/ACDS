"""Opt-in isolated-Mongo persistence/reload coverage for the assistant."""

import os
import uuid

import pytest
from pymongo import MongoClient

from services import phishing_investigation_service as investigation_module
from services import phishing_agent_store as agent_store_module
from services.phishing_investigation_agent import PhishingInvestigationAgent


pytestmark = pytest.mark.integration


class FakeProvider:
    name = "fake"
    version = "mongo-test"

    def complete(self, request, timeout_seconds):
        if not request["history"]:
            return {"type": "tool_call", "tool": "get_case_evidence", "arguments": {}}
        return {"type": "terminal", "status": "completed", "summary": "Mongo persisted evidence reviewed.", "findings": [], "evidence_refs": ["case:case-mongo-agent"], "uncertainties": []}


@pytest.fixture()
def isolated_mongo(monkeypatch):
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        pytest.skip("Mongo acceptance is opt-in: set ACDS_MONGO_ACCEPTANCE=1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    database = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not database:
        pytest.skip("Set ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB for Mongo acceptance")
    app_uri = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    app_db = os.getenv("DB_NAME", "acds")
    try:
        from config.settings import DB_NAME as configured_db, MONGO_URI as configured_uri

        app_db = configured_db
        app_uri = configured_uri
    except ImportError:
        pass
    if database.lower() == app_db.lower() or database.lower() == "acds":
        pytest.fail("Refusing assistant acceptance target application database")
    if uri.rstrip("/") == app_uri.rstrip("/") and database.lower() == app_db.lower():
        pytest.fail("Refusing assistant acceptance target configured application database")
    client = MongoClient(uri, serverSelectionTimeoutMS=1000)
    try:
        client.admin.command("ping")
    except Exception as exc:
        client.close()
        pytest.skip(f"Configured Mongo test database is unavailable: {exc.__class__.__name__}")
    case_collection = f"phishing_agent_acceptance_{uuid.uuid4().hex}"
    run_collection = f"phishing_agent_runs_{uuid.uuid4().hex}"
    monkeypatch.setattr(investigation_module, "COLLECTION", case_collection)
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[database][name])
    monkeypatch.setattr(agent_store_module, "AGENT_RUN_COLLECTION", run_collection)
    yield {"client": client, "database": database, "case_collection": case_collection, "run_collection": run_collection}
    client.close()


def test_mongo_agent_persists_and_reloads(isolated_mongo):
    store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    store.save_new({"case_id": "case-mongo-agent", "event": {"event_id": "event-mongo-agent", "source": "test", "sender": "sender@example.test", "subject": "Subject"}, "detection": {"status": "completed", "is_phishing": False, "severity": "LOW", "mode": "heuristic", "detector_version": "test"}, "evidence": {"items": ["bounded evidence"], "explanation": "evidence"}, "status": "detected", "assignment_version": 0, "decision_history": [], "created_at": "2026-01-01T00:00:00+00:00", "updated_at": "2026-01-01T00:00:00+00:00"})
    actor = {"id": "mongo-agent", "email": "mongo-agent@example.test", "role": "analyst"}
    first = PhishingInvestigationAgent(store=store, provider=FakeProvider()).start("case-mongo-agent", actor, "mongo-request")
    result = PhishingInvestigationAgent(store=store, provider=FakeProvider()).run(first["run_id"], actor)
    fresh_store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    fresh = PhishingInvestigationAgent(store=fresh_store, provider=FakeProvider()).get(result["run_id"], actor)
    assert result["status"] == "completed"
    assert fresh["decision_summary"]["summary"] == "Mongo persisted evidence reviewed."
    assert fresh["tool_calls"][0]["tool"] == "get_case_evidence"

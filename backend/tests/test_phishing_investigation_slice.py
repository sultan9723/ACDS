import json
import pytest
from concurrent.futures import ThreadPoolExecutor
from fastapi.testclient import TestClient

from api.routes import threats
from main import app
from services import phishing_investigation_service as investigation_module
from agents.detection_agent import DetectionAgent
from agents.explainability_agent import ExplainabilityAgent
from agents.orchestrator_agent import OrchestratorAgent


class FakeDetectionAgent:
    VERSION = "test-detector-1"


class FakeOrchestrator:
    detection_agent = FakeDetectionAgent()

    def __init__(self, should_fail=False):
        self.should_fail = should_fail

    def process_email(self, content, email_id, include_response=True):
        if self.should_fail:
            raise RuntimeError("detector unavailable")
        flagged = "verify" in content.lower() or "password" in content.lower()
        return {
            "incident_id": f"INC-{email_id}",
            "lifecycle_trace": {"state": "analyzing"},
            "pipeline_results": {
                "detection": {
                    "status": "completed",
                    "is_phishing": flagged,
                    "confidence": 0.96 if flagged else 0.04,
                    "risk_score": 96 if flagged else 4,
                    "severity": "HIGH" if flagged else "LOW",
                    "model_used": False,
                },
                "explainability": {
                    "status": "completed",
                    "explanation": "Credential language detected" if flagged else "No indicators",
                    "evidence": ["verify"] if flagged else [],
                    "iocs": {"keywords": ["verify"]} if flagged else {},
                    "keyword_analysis": {"urgency": ["verify"]} if flagged else {},
                },
            },
        }


@pytest.fixture()
def isolated_service(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "investigations.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    monkeypatch.setattr(threats, "get_phishing_investigation_service", lambda: service)
    return service


def actor(role="admin"):
    return {"id": f"{role}-1", "email": f"{role}@example.test", "role": role}


def test_investigation_requires_authentication(isolated_service):
    response = TestClient(app).post("/api/v1/threats/investigations", json={"content": "verify password"})
    assert response.status_code == 401


def test_scan_endpoint_requires_auth_and_accepts_exact_email_payload(monkeypatch):
    monkeypatch.setattr(threats, "get_orchestrator_agent", lambda: FakeOrchestrator())
    monkeypatch.setattr(threats, "save_scan_to_database", lambda data: "SCAN-EXACT")
    monkeypatch.setattr(threats, "save_threat_to_database", lambda data: "THREAT-EXACT")
    client = TestClient(app)
    payload = {"content": "verify your account at http://bad.example", "sender": "sender@example.test", "subject": "Verify now", "recipient": "analyst@example.test", "email_id": "mail-1"}
    try:
        assert client.post("/api/v1/threats/scan", json=payload).status_code == 401
        app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
        response = client.post("/api/v1/threats/scan", json=payload)
        assert response.status_code == 200, response.text
        assert response.json()["result"]["scan_id"] == "SCAN-EXACT"
    finally:
        app.dependency_overrides.clear()


def test_submission_idempotency_history_and_safe_response(monkeypatch, isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
    client = TestClient(app)
    payload = {
        "event_id": "customer-event-1",
        "source": "mailbox",
        "sender": "alert@example.test",
        "subject": "Verify account",
        "content": "Please verify your password immediately.",
    }
    try:
        first = client.post("/api/v1/threats/investigations", json=payload)
        assert first.status_code == 201, first.text
        case = first.json()["case"]
        duplicate = client.post("/api/v1/threats/investigations", json=payload)
        assert duplicate.status_code == 201
        assert duplicate.json()["case"]["case_id"] == case["case_id"]

        decision = client.post(f"/api/v1/threats/investigations/{case['case_id']}/decision", json={"decision": "true_positive", "notes": "Analyst confirmed."})
        assert decision.status_code == 200, decision.text
        assert decision.json()["case"]["status"] == "response_pending"
        approval = client.post(f"/api/v1/threats/investigations/{case['case_id']}/response/approval", json={"approved": True})
        assert approval.status_code == 200, approval.text
        execution = client.post(f"/api/v1/threats/investigations/{case['case_id']}/response/execute")
        assert execution.status_code == 200
        assert execution.json()["case"]["response"]["execution"]["real_enforcement"] is False
        repeated = client.post(f"/api/v1/threats/investigations/{case['case_id']}/response/execute")
        assert repeated.status_code == 409

        reloaded = client.get(f"/api/v1/threats/investigations/{case['case_id']}")
        assert reloaded.status_code == 200
        persisted = reloaded.json()["case"]
        assert persisted["detection"]["mode"] == "heuristic"
        assert persisted["event"]["event_id"] == "customer-event-1"
        assert {item["event_type"] for item in persisted["audit_events"]} >= {
            "submission_received", "detection_completed", "analyst_decision", "response_approval", "simulated_response_execution"
        }
        assert all("password" not in str(item) for item in persisted["audit_events"])
    finally:
        app.dependency_overrides.clear()


def test_unauthorized_response_approval_and_invalid_transition(isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: actor("user")
    client = TestClient(app)
    try:
        created = client.post("/api/v1/threats/investigations", json={"event_id": "event-user", "content": "verify account"}).json()["case"]
        decision = client.post(f"/api/v1/threats/investigations/{created['case_id']}/decision", json={"decision": "true_positive"})
        assert decision.status_code == 403
        app.dependency_overrides[threats.get_current_user] = lambda: actor("analyst")
        decision = client.post(f"/api/v1/threats/investigations/{created['case_id']}/decision", json={"decision": "true_positive"})
        assert decision.status_code == 200
        app.dependency_overrides[threats.get_current_user] = lambda: actor("user")
        approval = client.post(f"/api/v1/threats/investigations/{created['case_id']}/response/approval", json={"approved": True})
        assert approval.status_code == 403
        app.dependency_overrides[threats.get_current_user] = lambda: actor("analyst")
        invalid = client.post(f"/api/v1/threats/investigations/{created['case_id']}/decision", json={"decision": "false_positive"})
        assert invalid.status_code == 409
        assert client.get("/api/v1/threats/investigations/missing-case").status_code == 404
    finally:
        app.dependency_overrides.clear()


def test_failed_detection_is_not_safe(monkeypatch, tmp_path):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "failed.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator(should_fail=True))
    case = service.submit({"event_id": "failed-event", "content": "unavailable"}, actor())
    assert case["status"] == "detection_failed"
    assert case["detection"]["status"] == "failed"
    assert "is_phishing" not in case["detection"]
    assert case["evidence"]["status"] == "unavailable"


def test_default_mongo_mode_does_not_fallback_to_local(monkeypatch, tmp_path):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "must-not-write.json"), persistence_mode="mongo")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    with pytest.raises(investigation_module.PersistenceUnavailable):
        service.submit({"event_id": "mongo-required", "content": "verify account"}, actor())
    assert not (tmp_path / "must-not-write.json").exists()


def test_same_event_key_with_different_payload_is_conflict(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "conflict.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    service.submit({"event_id": "same-key", "content": "verify account"}, actor())
    with pytest.raises(investigation_module.EventConflict):
        service.submit({"event_id": "same-key", "content": "weekly schedule"}, actor())


def test_failed_state_update_does_not_persist_partial_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "failure.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    created = service.submit({"event_id": "update-failure", "content": "verify account"}, actor())
    original_write = store._write_local
    monkeypatch.setattr(store, "_write_local", lambda data: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(investigation_module.PersistenceUnavailable):
        service.decide(created["case_id"], "true_positive", "must not persist", actor())
    monkeypatch.setattr(store, "_write_local", original_write)
    restored = store.get(created["case_id"])
    assert restored["status"] == "detected"
    assert not any(item.get("event_type") == "analyst_decision" for item in restored["audit_events"])


def test_concurrent_execution_has_one_winner(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "concurrent.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    created = service.submit({"event_id": "concurrent-event", "content": "verify account"}, actor())
    service.decide(created["case_id"], "true_positive", None, actor())
    service.approve_response(created["case_id"], True, actor())
    def attempt_execution():
        try:
            return service.execute_response(created["case_id"], actor())
        except Exception as exc:  # the losing atomic transition is expected
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt_execution(), range(2)))
    assert sum(isinstance(result, dict) for result in results) == 1
    assert sum(isinstance(result, (ValueError, investigation_module.StateConflict)) for result in results) == 1
    final = store.get(created["case_id"])
    assert len(final["response"]["history"]) == 1


def test_concurrent_approval_has_one_winner(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "approval.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    created = service.submit({"event_id": "concurrent-approval", "content": "verify account"}, actor())
    service.decide(created["case_id"], "true_positive", None, actor())

    def attempt_approval():
        try:
            return service.approve_response(created["case_id"], True, actor())
        except Exception as exc:  # the losing atomic transition is expected
            return exc

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt_approval(), range(2)))
    assert sum(isinstance(result, dict) for result in results) == 1
    assert sum(isinstance(result, (ValueError, investigation_module.StateConflict)) for result in results) == 1
    final = store.get(created["case_id"])
    assert final["status"] == "response_approved"


def test_nested_bson_values_are_json_safe():
    from bson import ObjectId

    value = investigation_module.json_safe({"_id": ObjectId(), "nested": {"id": ObjectId()}})
    assert "_id" not in value
    assert isinstance(value["nested"]["id"], str)


def test_case_queue_pagination_filters_and_projection(isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
    client = TestClient(app)
    try:
        for event_id, content in (("queue-a", "verify your password"), ("queue-b", "weekly schedule"), ("queue-c", "verify account")):
            response = client.post("/api/v1/threats/investigations", json={"event_id": event_id, "subject": event_id, "content": content})
            assert response.status_code == 201, response.text

        page = client.get("/api/v1/threats/investigations", params={"page": 1, "page_size": 2, "sort_by": "case_id", "sort_order": "asc"})
        assert page.status_code == 200, page.text
        body = page.json()
        assert body["total"] == 3
        assert body["total_pages"] == 2
        assert len(body["cases"]) == 2
        assert [item["case_id"] for item in body["cases"]] == sorted(item["case_id"] for item in body["cases"])
        assert "content" not in str(body)
        assert "evidence" not in str(body)

        high = client.get("/api/v1/threats/investigations", params={"severity": "high", "status": "detected", "mine": "true"})
        assert high.status_code == 200
        assert high.json()["total"] == 2
        future = client.get("/api/v1/threats/investigations", params={"created_from": "2099-01-01T00:00:00+00:00"})
        assert future.status_code == 200 and future.json()["total"] == 0
        assert client.get("/api/v1/threats/investigations", params={"created_from": "2027-01-01T00:00:00+00:00", "created_to": "2026-01-01T00:00:00+00:00"}).status_code == 422
        assert client.get("/api/v1/threats/investigations", params={"status": "not-a-status"}).status_code == 422
        assert client.get("/api/v1/threats/investigations", params={"sort_by": "content"}).status_code == 422
        assert client.get("/api/v1/threats/investigations", params={"assigned_to": "x", "unassigned": "true"}).status_code == 422
    finally:
        app.dependency_overrides.clear()


def test_assignment_validates_role_and_rejects_stale_version(monkeypatch, isolated_service):
    admin = actor("admin")
    analyst = {"id": "analyst-1", "email": "analyst@example.test", "role": "analyst", "is_active": True}
    regular = {"id": "user-1", "email": "user@example.test", "role": "user", "is_active": True}
    monkeypatch.setattr(threats, "get_user_by_email", lambda email: analyst if email == analyst["email"] else regular)
    app.dependency_overrides[threats.get_current_user] = lambda: admin
    client = TestClient(app)
    try:
        created = client.post("/api/v1/threats/investigations", json={"event_id": "assignment-case", "content": "verify account"}).json()["case"]
        assigned = client.post(f"/api/v1/threats/investigations/{created['case_id']}/assignment", json={"assignee_id": analyst["email"], "expected_assignment_version": 0})
        assert assigned.status_code == 200, assigned.text
        assert assigned.json()["case"]["owner"]["email"] == analyst["email"]
        assert assigned.json()["case"]["assignment_version"] == 1
        assert assigned.json()["case"]["audit_events"][-1]["event_type"] == "case_assignment_changed"
        stale = client.post(f"/api/v1/threats/investigations/{created['case_id']}/assignment", json={"assignee_id": None, "expected_assignment_version": 0})
        assert stale.status_code == 409
        invalid = client.post(f"/api/v1/threats/investigations/{created['case_id']}/assignment", json={"assignee_id": regular["email"], "expected_assignment_version": 1})
        assert invalid.status_code == 422
        app.dependency_overrides[threats.get_current_user] = lambda: regular
        forbidden = client.post(f"/api/v1/threats/investigations/{created['case_id']}/assignment", json={"assignee_id": analyst["email"], "expected_assignment_version": 1})
        assert forbidden.status_code == 403
    finally:
        app.dependency_overrides.clear()


def test_assignment_failure_does_not_persist_owner_or_audit(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "assignment-failure.json"), persistence_mode="local")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: FakeOrchestrator())
    created = service.submit({"event_id": "assignment-failure", "content": "verify account"}, actor())
    original_write = store._write_local
    monkeypatch.setattr(store, "_write_local", lambda data: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(investigation_module.PersistenceUnavailable):
        service.assign(created["case_id"], {"id": "analyst-1", "email": "analyst@example.test", "role": "analyst"}, 0, actor())
    monkeypatch.setattr(store, "_write_local", original_write)
    restored = store.get(created["case_id"])
    assert restored["owner"]["email"] == actor()["email"]
    assert restored["assignment_version"] == 0
    assert not any(item.get("event_type") == "case_assignment_changed" for item in restored["audit_events"])


def test_slice_uses_actual_detector_and_evidence(tmp_path, monkeypatch):
    detector = DetectionAgent()
    if detector.model is None:
        pytest.skip("No local phishing model artifact is installed")
    orchestrator = OrchestratorAgent(str(tmp_path / "incidents.json"))
    orchestrator._detection_agent = detector
    orchestrator._explainability_agent = ExplainabilityAgent()
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "actual.json"), persistence_mode="local")
    monkeypatch.setattr(investigation_module, "get_collection", None)
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: orchestrator)
    case = service.submit({"event_id": "actual-detector-event", "content": "Urgent: verify your account at http://bad.example/login"}, actor())
    assert case["detection"]["status"] == "completed"
    assert case["detection"]["mode"] == "ml_model"
    assert case["evidence"]["items"]

def import_payload(import_id="batch-1", records=None):
    return {
        "schema_version": "1.0",
        "import_id": import_id,
        "source": "customer-json",
        "provenance": {"file_name": "inert-example.json", "format": "acds.email.batch"},
        "records": records or [
            {"source_record_id": "mail-1", "event_time": "2026-01-01T12:00:00Z", "sender": "sender@example.test", "subject": "Verify account", "content": "Please verify your password.", "metadata": {"folder": "inbox"}},
            {"source_record_id": "mail-2", "event_time": "2026-01-01T12:01:00Z", "sender": "notice@example.test", "subject": "Weekly notice", "content": "Weekly schedule attached as text.", "metadata": {}},
        ],
    }


def test_authenticated_json_import_persists_results_and_retries(isolated_service):
    client = TestClient(app)
    payload = import_payload()
    unauthenticated = client.post("/api/v1/threats/investigations/import", json=payload)
    assert unauthenticated.status_code == 401
    app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
    try:
        response = client.post("/api/v1/threats/investigations/import", json=payload)
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["import"]["status"] == "completed"
        assert body["import"]["summary"] == {"total": 2, "completed": 2, "duplicate": 0, "conflict": 0, "failed": 0}
        assert {item["outcome"] for item in body["import"]["records"]} == {"completed"}
        assert all(item.get("case_id") for item in body["import"]["records"])
        retry = client.post("/api/v1/threats/investigations/import", json=payload)
        assert retry.status_code == 201
        assert retry.json()["idempotent"] is True
        assert retry.json()["import"]["records"] == body["import"]["records"]
        case_id = body["import"]["records"][0]["case_id"]
        persisted = client.get(f"/api/v1/threats/investigations/{case_id}").json()["case"]
        assert persisted["event"]["source_namespace"] == "customer-json::json_batch"
        assert persisted["event"]["source_record_id"] == "mail-1"
        assert persisted["event"]["event_time"] == "2026-01-01T12:00:00Z"
        assert persisted["event"]["ingested_at"]
        assert persisted["event"]["provenance"]["import_id"] == "batch-1"
        assert {item["event_type"] for item in persisted["audit_events"]} >= {"submission_received", "detection_completed"}
    finally:
        app.dependency_overrides.clear()


def test_import_rejects_role_invalid_records_limits_and_changed_identity(isolated_service):
    client = TestClient(app)
    app.dependency_overrides[threats.get_current_user] = lambda: actor("user")
    try:
        assert client.post("/api/v1/threats/investigations/import", json=import_payload("role")).status_code == 403
        app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
        malformed = import_payload("malformed")
        malformed["records"][0]["event_time"] = "not-a-timestamp"
        assert client.post("/api/v1/threats/investigations/import", json=malformed).status_code == 422
        oversized = import_payload("oversized")
        oversized["records"] = [{"source_record_id": str(i), "event_time": "2026-01-01T00:00:00Z", "content": "x"} for i in range(101)]
        assert client.post("/api/v1/threats/investigations/import", json=oversized).status_code == 422
        original = import_payload("changed")
        assert client.post("/api/v1/threats/investigations/import", json=original).status_code == 201
        changed = import_payload("changed")
        changed["records"][0]["content"] = "different content"
        assert client.post("/api/v1/threats/investigations/import", json=changed).status_code == 409
        other_import = import_payload("changed-record", [dict(original["records"][0], content="different content")])
        response = client.post("/api/v1/threats/investigations/import", json=other_import)
        assert response.status_code == 201
        assert response.json()["import"]["records"][0]["outcome"] == "conflict"
    finally:
        app.dependency_overrides.clear()

class SelectiveFailOrchestrator(FakeOrchestrator):
    def process_email(self, content, email_id, include_response=True):
        if content == "detector-fails":
            raise RuntimeError("detector unavailable")
        return super().process_email(content, email_id, include_response)


def test_import_partial_failure_is_visible_and_not_safe(isolated_service):
    isolated_service.orchestrator_factory = lambda: SelectiveFailOrchestrator()
    app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
    client = TestClient(app)
    payload = import_payload("partial", [
        {"source_record_id": "good", "event_time": "2026-01-01T00:00:00Z", "content": "weekly notice"},
        {"source_record_id": "bad", "event_time": "2026-01-01T00:01:00Z", "content": "detector-fails"},
    ])
    try:
        response = client.post("/api/v1/threats/investigations/import", json=payload)
        assert response.status_code == 201, response.text
        imported = response.json()["import"]
        assert imported["status"] == "partial"
        assert imported["summary"]["completed"] == 1
        assert imported["summary"]["failed"] == 1
        failed = next(item for item in imported["records"] if item["source_record_id"] == "bad")
        assert failed["outcome"] == "failed"
        failed_case = client.get(f"/api/v1/threats/investigations/{failed['case_id']}").json()["case"]
        assert failed_case["status"] == "detection_failed"
        assert "safe" not in str(failed).lower()
        assert {item["event_type"] for item in imported["audit_events"]} == {"import_submitted", "import_completed"}
    finally:
        app.dependency_overrides.clear()


def test_import_request_byte_limit_is_enforced(isolated_service):
    app.dependency_overrides[threats.get_current_user] = lambda: actor("admin")
    client = TestClient(app)
    payload = import_payload("too-large")
    payload["records"][0]["content"] = "x" * (investigation_module.MAX_IMPORT_BYTES + 1)
    try:
        response = client.post("/api/v1/threats/investigations/import", content=json.dumps(payload), headers={"content-type": "application/json"})
        assert response.status_code == 413
    finally:
        app.dependency_overrides.clear()

def test_resume_preserves_persisted_detection_failure(isolated_service):
    isolated_service.orchestrator_factory = lambda: SelectiveFailOrchestrator()
    payload = import_payload("resume-failed", [
        {"source_record_id": "bad", "event_time": "2026-01-01T00:00:00Z", "content": "detector-fails"},
    ])
    imported, idempotent = isolated_service.import_batch(payload, actor("admin"))
    assert idempotent is False
    assert imported["status"] == "partial"
    resumed = isolated_service.resume_import(payload["import_id"], actor("admin"))
    assert resumed["status"] == "partial"
    assert resumed["summary"] == {"total": 1, "completed": 0, "duplicate": 0, "conflict": 0, "failed": 1}
    assert resumed["records"][0]["outcome"] == "failed"


def test_stale_import_lease_cannot_overwrite_newer_claim(tmp_path, monkeypatch):
    monkeypatch.setattr(investigation_module, "get_collection", None)
    store = investigation_module.PhishingInvestigationStore(str(tmp_path / "leases.json"), persistence_mode="local")
    store.save_import({
        "import_id": "lease-test",
        "status": "processing",
        "records": [{"source_record_id": "mail-1", "state": "pending", "lease_id": None, "lease_at": None}],
    })
    first = store.claim_import_record("lease-test", "mail-1", "lease-old")
    data = store._read_local()
    data["imports"][0]["records"][0]["lease_at"] = "2000-01-01T00:00:00+00:00"
    store._write_local(data)
    second = store.claim_import_record("lease-test", "mail-1", "lease-new")
    assert first["lease_id"] == "lease-old"
    assert second["lease_id"] == "lease-new"
    with pytest.raises(investigation_module.StateConflict):
        store.update_import_record("lease-test", "mail-1", "lease-old", {"state": "completed", "outcome": "completed"})

import time
from types import SimpleNamespace

from fastapi.testclient import TestClient

from api.routes import auth as auth_routes
from api.routes import threats as threats_routes
from main import app
from services.phishing_test_run_service import PhishingTestRunBusyError, PhishingTestRunService


class _Repo:
    def __init__(self):
        self.events = []

    def save_activity_log(self, record):
        self.events.append(record)
        return True

    def list_run_events(self, run_id, limit=500):
        return [item for item in self.events if item.get("run_id") == run_id]

    def list_activity_logs(self, limit=100, event_type=None):
        records = self.events
        if event_type:
            records = [item for item in records if item.get("event") == event_type]
        return SimpleNamespace(records=records[-limit:])


def test_stage_events_are_ordered_and_correlated():
    service = PhishingTestRunService()
    service.repository = _Repo()
    for stage, status in (("detection", "started"), ("detection", "completed"), ("response", "skipped")):
        service._record_stage_event("RUN-1", "RUN-1-001", {"stage": stage, "status": status, "duration_ms": 0})
    events = service.get_run_events("RUN-1")
    assert [item["stage"] for item in events] == ["detection", "detection", "response"]
    assert [item["sequence"] for item in events] == [1, 2, 3]
    assert all(item["run_id"] == "RUN-1" and item["sample_id"] == "RUN-1-001" for item in events)


def test_failed_stage_does_not_complete_same_attempt():
    service = PhishingTestRunService()
    service.repository = _Repo()
    service._record_stage_event("RUN-2", "RUN-2-001", {"stage": "explainability", "status": "started"})
    service._record_stage_event("RUN-2", "RUN-2-001", {"stage": "explainability", "status": "failed", "error": "unavailable"})
    events = service.get_run_events("RUN-2")
    assert [item["status"] for item in events] == ["started", "failed"]
    assert not any(item["status"] == "completed" for item in events[1:])


def test_single_process_runner_rejects_concurrent_start(monkeypatch):
    service = PhishingTestRunService()
    service._worker_thread = type("LiveThread", (), {"is_alive": lambda self: True})()
    try:
        service.start_test_batch()
    except PhishingTestRunBusyError:
        pass
    else:
        raise AssertionError("concurrent phishing run was accepted")


def test_status_route_polls_to_terminal_and_reloads_completed_run(monkeypatch):
    run_id = "PHISH-STATUS-REGRESSION"
    repository = _Repo()
    service = PhishingTestRunService()
    service.repository = repository

    def controlled_run(run_id=None, **_kwargs):
        service._active_run = {
            "session_id": run_id,
            "run_id": run_id,
            "status": "running",
            "current_sample_id": f"{run_id}-001",
            "current_stage": "detection",
        }
        time.sleep(0.03)
        summary = {
            "run_id": run_id,
            "status": "completed",
            "total_scanned": 1,
            "failed": 0,
            "counts": {"completed": 1, "failed": 0, "flagged": 1, "safe": 0, "reports": 1},
        }
        service._last_run = {
            "session_id": run_id,
            "run_id": run_id,
            "status": "completed",
            "summary": summary,
        }
        repository.save_activity_log(
            {"event": "phishing_test_run_completed", "run_id": run_id, "run_status": "completed"}
        )
        service._active_run = None
        return {"success": True, "run_id": run_id, "status": "completed", "summary": summary, "results": []}

    monkeypatch.setattr(service, "run_test_batch", controlled_run)
    original_start = service.start_test_batch

    def start_with_fixed_id(**kwargs):
        return original_start(run_id=run_id, **kwargs)

    monkeypatch.setattr(service, "start_test_batch", start_with_fixed_id)
    monkeypatch.setattr(threats_routes, "get_phishing_test_run_service", lambda: service)
    app.dependency_overrides[auth_routes.get_current_user] = lambda: {"id": "test-admin", "role": "admin"}
    client = TestClient(app)
    try:
        started = client.post("/api/v1/threats/phishing/test-run/start", json={"count": 1})
        assert started.status_code == 200
        assert started.json()["run_id"] == run_id

        terminal = None
        for _ in range(30):
            response = client.get(
                "/api/v1/threats/phishing/test-run/status",
                params={"run_id": run_id},
            )
            assert response.status_code == 200
            terminal = response.json()["status"]
            if terminal["terminal"]:
                break
            time.sleep(0.01)
        assert terminal["status"] == "completed"
        assert terminal["summary"]["counts"]["reports"] == 1

        reloaded = PhishingTestRunService()
        reloaded.repository = repository
        restored = reloaded.get_run_status(run_id)
        assert restored["status"] == "completed"
        assert restored["terminal"] is True
    finally:
        app.dependency_overrides.pop(auth_routes.get_current_user, None)


def test_missing_terminal_record_after_restart_is_marked_interrupted():
    service = PhishingTestRunService()
    service.repository = _Repo()

    status = service.get_run_status("PHISH-INTERRUPTED-ISOLATED")

    assert status["status"] == "interrupted"
    assert status["terminal"] is True

"""Opt-in authenticated Mongo acceptance for the guided phishing demo."""

import multiprocessing
import os
import time
import uuid
from pathlib import Path

import pytest
from pymongo import MongoClient

from backend.services import phishing_investigation_service as investigation_module
from backend.services import phishing_test_run_service as demo_module
from backend.services.phishing_backup_restore import create_mongo_backup, restore_mongo_backup
from backend.services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from backend.services.phishing_test_run_service import PhishingGuidedDemoService


pytestmark = pytest.mark.integration
ACTOR = {"id": "guided-mongo-analyst", "email": "guided-mongo@example.test", "role": "analyst"}


class MongoFakeOrchestrator:
    class Detection:
        VERSION = "guided-mongo-detector"

    detection_agent = Detection()

    def process_email(self, content, email_id, include_response=False):
        phishing = "verify" in content.lower() or "password" in content.lower()
        return {"pipeline_results": {"detection": {"status": "completed", "is_phishing": phishing, "confidence": .95 if phishing else .05, "risk_score": .95 if phishing else .05, "severity": "HIGH" if phishing else "LOW", "model_used": False}, "explainability": {"explanation": "Synthetic Mongo acceptance evidence", "evidence": ["synthetic indicator"] if phishing else []}}, "lifecycle_trace": {"state": "completed"}}


def _mongo_service(uri, database):
    client = MongoClient(uri, serverSelectionTimeoutMS=2000)
    investigation_module.get_collection = lambda name: client[database][name]
    store = PhishingInvestigationStore(persistence_mode="mongo")
    investigations = PhishingInvestigationService(store=store, orchestrator_factory=MongoFakeOrchestrator)
    return client, PhishingGuidedDemoService(investigations, pace_seconds=.02, poll_seconds=.02, human_timeout_seconds=3)


def _start_process(uri, database, request_key, queue):
    client, service = _mongo_service(uri, database)
    try:
        run, idempotent = service.start(request_key, ACTOR)
        queue.put({"run_id": run["run_id"], "idempotent": idempotent})
        service.stop(run["run_id"], ACTOR)
        time.sleep(.1)
    except Exception as exc:
        queue.put({"error": exc.__class__.__name__})
    finally:
        client.close()


def _stale_update_process(uri, database, run_id, worker_id, queue):
    client, service = _mongo_service(uri, database)
    try:
        service.store.update(run_id, worker_id, {"current_stage": "stale_worker_advanced"})
        queue.put({"accepted": True})
    except Exception as exc:
        queue.put({"accepted": False, "error": exc.__class__.__name__})
    finally:
        client.close()


@pytest.fixture()
def isolated_mongo(monkeypatch):
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        pytest.skip("Mongo acceptance is opt-in: set ACDS_MONGO_ACCEPTANCE=1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    if not uri:
        pytest.skip("Set ACDS_MONGO_TEST_URI for Mongo acceptance")
    database = f"acds_acceptance_guided_{uuid.uuid4().hex[:16]}"
    if database == "acds" or database.startswith("acds_") is False:
        pytest.fail("Generated guided-demo database failed isolation check")
    client = MongoClient(uri, serverSelectionTimeoutMS=1500)
    try:
        client.admin.command("ping")
    except Exception as exc:
        client.close()
        pytest.skip(f"Authenticated isolated Mongo is unavailable: {exc.__class__.__name__}")
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[database][name])
    yield client, database, uri
    client.close()


def _wait(service, run_id, predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run = service.get(run_id, ACTOR)
        if predicate(run):
            return run
        time.sleep(.05)
    raise AssertionError(f"guided run did not reach expected state: {service.get(run_id, ACTOR)}")


def test_mongo_start_race_stale_worker_and_queue_isolation(isolated_mongo):
    client, database, uri = isolated_mongo
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = [context.Process(target=_start_process, args=(uri, database, "same-request", queue)) for _ in range(2)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(15)
        assert process.exitcode == 0
    results = [queue.get(timeout=2) for _ in processes]
    assert sum(item.get("idempotent") is False for item in results) == 1
    assert client[database][demo_module.GUIDED_DEMO_COLLECTION].count_documents({"request_key": "same-request"}) == 1

    client[database][demo_module.GUIDED_DEMO_COLLECTION].update_many(
        {"active_slot": "single-org-phishing-guided-demo"},
        {"$set": {"status": "stopped", "terminal": True}, "$unset": {"active_slot": ""}},
    )

    run_id = "PHD-TAKEOVER-" + uuid.uuid4().hex[:8]
    client[database][demo_module.GUIDED_DEMO_COLLECTION].insert_one({"run_id": run_id, "actor_id": ACTOR["id"], "request_key": "takeover", "worker_id": "old-worker", "status": "awaiting_decision", "terminal": False, "active_slot": "single-org-phishing-guided-demo", "cancel_requested": False, "version": 1, "updated_at": "2026-11-10T00:00:00+00:00"})
    client[database][demo_module.GUIDED_DEMO_COLLECTION].update_one({"run_id": run_id}, {"$set": {"worker_id": "new-worker"}})
    stale_queue = context.Queue()
    stale = context.Process(target=_stale_update_process, args=(uri, database, run_id, "old-worker", stale_queue))
    stale.start(); stale.join(10)
    assert stale.exitcode == 0
    assert stale_queue.get(timeout=2)["accepted"] is False

    client[database][demo_module.GUIDED_DEMO_COLLECTION].update_one({"run_id": run_id}, {"$set": {"worker_id": "old-worker", "cancel_requested": True, "status": "stopping"}})
    stopped_queue = context.Queue()
    stopped = context.Process(target=_stale_update_process, args=(uri, database, run_id, "old-worker", stopped_queue))
    stopped.start(); stopped.join(10)
    assert stopped.exitcode == 0
    assert stopped_queue.get(timeout=2)["accepted"] is False


def test_mongo_guided_flow_report_and_restore_safety(isolated_mongo, monkeypatch, tmp_path):
    client, database, _uri = isolated_mongo
    reports = tmp_path / "reports"
    monkeypatch.setenv("INCIDENT_REPORTS_DIR", str(reports))
    import backend.services.incident_report_generator as report_module
    report_module._report_generator = None
    store = PhishingInvestigationStore(persistence_mode="mongo")
    investigations = PhishingInvestigationService(store=store, orchestrator_factory=MongoFakeOrchestrator)
    service = PhishingGuidedDemoService(investigations, pace_seconds=.01, poll_seconds=.02, human_timeout_seconds=4)
    started, _ = service.start("full-flow", ACTOR)
    waiting = _wait(service, started["run_id"], lambda run: run.get("required_action") == "record_true_positive_decision")
    case = investigations.get(waiting["case_id"])
    investigations.decide(case["case_id"], "true_positive", "synthetic guided approval", ACTOR)
    waiting = _wait(service, started["run_id"], lambda run: run.get("required_action") == "approve_simulated_response")
    case = investigations.get(waiting["case_id"])
    investigations.approve_response(case["case_id"], True, ACTOR, expected_proposal_version=case["response"]["proposal_version"])
    completed = _wait(service, started["run_id"], lambda run: run.get("status") == "completed")
    final_case = investigations.get(completed["case_id"])
    assert final_case["response"]["status"] == "simulated_completed"
    assert final_case["report"]["status"] == "generated"
    assert final_case["report"]["report_id"]
    from backend.services.incident_report_generator import get_incident_report_generator
    report_metadata = get_incident_report_generator().get_report_by_id(final_case["report"]["report_id"])
    pdf = Path(report_metadata["filepath"])
    assert pdf.is_file()
    assert pdf.read_bytes()[:5] == b"%PDF-"
    assert report_metadata["threat_id"] == completed["case_id"]
    queue = investigations.list_cases(page=1, page_size=100)
    assert completed["case_id"] not in {item["case_id"] for item in queue["items"]}

    backup = tmp_path / "backup"
    manifest = create_mongo_backup(client, database, str(backup), str(reports))
    assert manifest["scope"]["collections"]["demo_runs"] == "phishing_demo_runs"
    restored_db = f"acds_acceptance_guided_restore_{uuid.uuid4().hex[:12]}"
    restored_reports = tmp_path / "restored-reports"
    restored = restore_mongo_backup(client, str(backup), restored_db, str(restored_reports))
    assert restored["passed"] is True
    restored_run = client[restored_db]["phishing_demo_runs"].find_one({"run_id": completed["run_id"]})
    assert restored_run["status"] == "completed"
    assert restored_run.get("active_slot") is None
    restored_case = client[restored_db]["phishing_investigations"].find_one({"case_id": completed["case_id"]})
    assert restored_case["response"]["status"] == "simulated_completed"
    assert restored_case["response"]["execution"]["real_enforcement"] is False

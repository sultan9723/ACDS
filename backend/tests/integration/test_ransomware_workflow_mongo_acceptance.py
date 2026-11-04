"""Opt-in authenticated Mongo acceptance for the shared ransomware workflow."""

from datetime import datetime, timezone
import multiprocessing
import os
import uuid

import pytest
from pymongo import MongoClient

from database import connection as database_connection
from services import incident_report_generator as report_module
from services import phishing_investigation_service as investigation_module
from services.phishing_backup_restore import acquire_quiescence, create_mongo_backup, release_quiescence, restore_mongo_backup
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from services.phishing_investigation_service import StateConflict
from services.incident_report_generator import IncidentReportGenerator


pytestmark = pytest.mark.integration


@pytest.fixture()
def isolated_mongo(monkeypatch):
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        pytest.skip("Mongo acceptance is opt-in: set ACDS_MONGO_ACCEPTANCE=1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    configured_database = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not configured_database:
        pytest.skip("Set ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB for Mongo acceptance")
    if configured_database.lower() == "acds":
        pytest.fail("Refusing ransomware acceptance target application database")
    database = f"{configured_database[:40]}_{uuid.uuid4().hex[:12]}"
    client = MongoClient(uri, serverSelectionTimeoutMS=1500, connectTimeoutMS=1500)
    try:
        client.admin.command("ping")
        client[database].command("listCollections")
    except Exception as exc:
        client.close()
        pytest.skip(f"Configured Mongo test database is unavailable: {exc.__class__.__name__}")
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[database][name])
    monkeypatch.setattr(database_connection, "get_collection", lambda name: client[database][name])
    yield client, database
    client.close()


def _payload(import_id="ransomware-mongo-import"):
    return {
        "schema_version": "1.0",
        "import_id": import_id,
        "source": "synthetic-edr",
        "provenance": {"fixture": "ransomware-mongo-acceptance"},
        "records": [{
            "source_record_id": "mongo-telemetry-1",
            "event_id": "mongo-telemetry-1",
            "event_time": datetime.now(timezone.utc).isoformat(),
            "host_id": "mongo-host-1",
            "process_id": "mongo-process-1",
            "process_name": "vssadmin.exe",
            "command": "vssadmin delete shadows /all /quiet",
            "behavior": {"file_operations": "simulated"},
            "observed_evidence": ["synthetic shadow-copy marker"],
        }],
    }


def _duplicate_worker(uri, database, payload, queue):
    from pymongo import MongoClient
    from services import phishing_investigation_service as worker_module
    from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore

    client = MongoClient(uri, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000)
    worker_module.get_collection = lambda name: client[database][name]
    try:
        actor = {"id": "ransomware-worker", "email": "ransomware-worker@example.test", "role": "analyst"}
        value = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo")).import_batch(payload, actor, event_kind="ransomware_behavior")
        queue.put({"ok": True, "idempotent": value[1]})
    except Exception as exc:
        queue.put({"ok": False, "error": exc.__class__.__name__})
    finally:
        client.close()


def _case_worker(uri, database, operation, payload, queue):
    from pymongo import MongoClient
    from services import phishing_investigation_service as worker_module
    from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore

    client = MongoClient(uri, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000)
    worker_module.get_collection = lambda name: client[database][name]
    actor = {"id": "ransomware-race-worker", "email": "ransomware-race@example.test", "role": "analyst"}
    try:
        service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
        if operation == "assign":
            value = service.assign(payload["case_id"], payload["assignee"], 0, actor)
        elif operation == "approve":
            value = service.approve_response(payload["case_id"], True, actor, expected_proposal_version=1)
        elif operation == "execute":
            value = service.execute_response(payload["case_id"], actor)
        else:
            raise ValueError(operation)
        queue.put({"ok": True, "operation": operation})
    except Exception as exc:
        queue.put({"ok": False, "operation": operation, "error": exc.__class__.__name__})
    finally:
        client.close()


def test_ransomware_import_reload_backup_restore_and_replay(isolated_mongo, monkeypatch, tmp_path):
    client, database = isolated_mongo
    actor = {"id": "ransomware-analyst", "email": "ransomware-analyst@example.test", "role": "analyst"}
    store = PhishingInvestigationStore(persistence_mode="mongo")
    service = PhishingInvestigationService(store=store)
    payload = _payload()
    first = service.import_batch(payload, actor, event_kind="ransomware_behavior")[0]
    assert first["summary"]["completed"] == 1
    duplicate, idempotent = service.import_batch(payload, actor, event_kind="ransomware_behavior")
    assert idempotent is True
    assert duplicate["records"][0]["case_id"] == first["records"][0]["case_id"]
    case_id = first["records"][0]["case_id"]

    reloaded = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    case = reloaded.get(case_id)
    assert case and case["evidence"]["provenance"]["fixture"] == "ransomware-mongo-acceptance"
    reloaded.decide(case_id, "true_positive", "Synthetic review", actor)
    approved = reloaded.approve_response(case_id, True, actor, expected_proposal_version=1)
    client[database]["phishing_investigations"].update_one({"case_id": case_id}, {"$set": {"response.proposed_actions": ["changed_after_approval"]}})
    with pytest.raises(StateConflict):
        reloaded.execute_response(case_id, actor)
    client[database]["phishing_investigations"].update_one({"case_id": case_id}, {"$set": {"response.proposed_actions": approved["response"]["proposed_actions"]}})

    reports_dir = tmp_path / "reports"
    generator = IncidentReportGenerator(str(reports_dir))
    monkeypatch.setattr(report_module, "get_incident_report_generator", lambda: generator)
    generated = reloaded.generate_report(case_id, actor)
    assert generated["report"]["report_id"] == f"RPT-PHISHING-{case_id}"
    assert (reports_dir / "reports_metadata.json").is_file()

    backup_dir = tmp_path / "backup"
    owner = "ransomware-acceptance"
    acquire_quiescence(client, database, owner=owner)
    try:
        manifest = create_mongo_backup(client, database, str(backup_dir), str(reports_dir), live_writes_quiesced=True, quiescence_owner=owner)
    finally:
        release_quiescence(client, database, owner=owner)
    assert manifest["consistency"]["type"] == "quiesced_logical_snapshot"

    restored_db = f"{database}_restored"
    restored_reports = tmp_path / "restored-reports"
    restored = restore_mongo_backup(client, str(backup_dir), restored_db, str(restored_reports), application_database="acds")
    assert restored["passed"] is True
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[restored_db][name])
    monkeypatch.setattr(database_connection, "get_collection", lambda name: client[restored_db][name])
    restored_service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    restored_case = restored_service.get(case_id)
    assert restored_case["restore_safety"]
    assert restored_case["status"] == "response_pending"
    replayed, replay_idempotent = restored_service.import_batch(payload, actor, event_kind="ransomware_behavior")
    assert replay_idempotent is True
    assert replayed["records"][0]["case_id"] == case_id


def test_ransomware_assignment_approval_and_execution_races_are_atomic(isolated_mongo):
    client, database = isolated_mongo
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    actor = {"id": "ransomware-admin", "email": "ransomware-admin@example.test", "role": "admin"}
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    imported, _ = service.import_batch(_payload(import_id="ransomware-race-import"), actor, event_kind="ransomware_behavior")
    case_id = imported["records"][0]["case_id"]
    context = multiprocessing.get_context("spawn")

    def run_race(operation, payloads):
        queue = context.Queue()
        processes = [context.Process(target=_case_worker, args=(uri, database, operation, payload, queue)) for payload in payloads]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
            assert not process.is_alive()
            assert process.exitcode == 0
        return [queue.get(timeout=3), queue.get(timeout=3)]

    assignments = run_race("assign", [{"case_id": case_id, "assignee": {"id": "analyst-a", "email": "a@example.test", "role": "analyst"}}, {"case_id": case_id, "assignee": {"id": "analyst-b", "email": "b@example.test", "role": "analyst"}}])
    assert sum(item["ok"] for item in assignments) == 1, assignments
    assert sum(item.get("error") == "StateConflict" for item in assignments) == 1, assignments

    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    service.decide(case_id, "true_positive", "Synthetic ransomware review", actor)
    approvals = run_race("approve", [{"case_id": case_id}, {"case_id": case_id}])
    assert sum(item["ok"] for item in approvals) == 1, approvals
    assert sum(item.get("error") in {"StateConflict", "ValueError"} for item in approvals) == 1, approvals
    executions = run_race("execute", [{"case_id": case_id}, {"case_id": case_id}])
    assert sum(item["ok"] for item in executions) == 1, executions
    final = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo")).get(case_id)
    assert final["response"]["status"] == "simulated_completed"
    assert len(final["response"]["history"]) == 1
    assert len([entry for entry in final["audit_events"] if entry["event_type"] == "simulated_response_execution"]) == 1


def test_concurrent_identical_ransomware_imports_are_idempotent(isolated_mongo):
    client, database = isolated_mongo
    payload = _payload(import_id="ransomware-concurrent-import")
    queue = multiprocessing.get_context("spawn").Queue()
    processes = [multiprocessing.get_context("spawn").Process(target=_duplicate_worker, args=(os.getenv("ACDS_MONGO_TEST_URI"), database, payload, queue)) for _ in range(2)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(20)
        assert not process.is_alive()
        assert process.exitcode == 0
    results = [queue.get(timeout=3), queue.get(timeout=3)]
    assert all(item["ok"] for item in results), results
    assert client[database][investigation_module.IMPORT_COLLECTION].count_documents({"import_id": payload["import_id"]}) == 1
    assert client[database][investigation_module.COLLECTION].count_documents({"event.event_id": {"$exists": True}}) == 1

"""Opt-in authenticated Mongo acceptance for the credential workflow.

This test only runs when the existing isolated-Mongo fixture variables are
provided by the operator. It never drops collections or targets ``acds``.
"""

from datetime import datetime, timedelta, timezone
import multiprocessing
import os
import uuid
from pathlib import Path

import pytest
from pymongo import MongoClient

from services.credential_stuffing_service import CredentialStuffingService
from services import credential_stuffing_service as credential_module
from services import phishing_investigation_service as investigation_module
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from services.phishing_backup_restore import BackupError, acquire_quiescence, create_mongo_backup, release_quiescence, restore_mongo_backup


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
        pytest.fail("Refusing credential acceptance target application database")
    # Keep the generated name below MongoDB's 63-character database limit
    # even when the operator supplies a descriptive acceptance prefix.
    database = f"acds_acceptance_{uuid.uuid4().hex[:20]}"
    client = MongoClient(uri, serverSelectionTimeoutMS=1500, connectTimeoutMS=1500)
    try:
        client.admin.command("ping")
        client[database].command("listCollections")
    except Exception as exc:
        client.close()
        pytest.skip(f"Configured Mongo test database is unavailable: {exc.__class__.__name__}")
    monkeypatch.setattr(credential_module, "get_collection", lambda name: client[database][name])
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[database][name])
    yield client, database
    client.close()


def _record(index: int, event_time: datetime) -> dict:
    return {
        "source_record_id": f"credential-record-{index}",
        "event_id": f"credential-event-{index}",
        "event_time": event_time.isoformat(),
        "account": f"customer-account-{index % 6}",
        "source_ip": "198.51.100.42",
        "login_outcome": "failure",
    }


def _credential_worker(uri: str, database: str, operation: str, payload: dict, queue):
    from pymongo import MongoClient
    from services import credential_stuffing_service as credential_module
    from services import phishing_investigation_service as investigation_module

    client = MongoClient(uri, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000)
    credential_module.get_collection = lambda name: client[database][name]
    investigation_module.get_collection = lambda name: client[database][name]
    detector = CredentialStuffingService()
    detector._get_model = lambda: None
    credential_module.get_credential_stuffing_service = lambda: detector
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    actor = {"id": "credential-worker", "email": "credential-worker@example.test", "role": "analyst"}
    try:
        if operation == "import":
            value = service.import_batch(payload, actor, event_kind="credential_login")
        elif operation == "assign":
            value = service.assign(payload["case_id"], payload["assignee"], payload["expected_version"], actor)
        elif operation == "approve":
            value = service.approve_response(payload["case_id"], True, actor, expected_proposal_version=payload.get("expected_proposal_version"))
        elif operation == "execute":
            value = service.execute_response(payload["case_id"], actor)
        else:
            raise ValueError(operation)
        queue.put({"ok": True, "value": value})
    except Exception as exc:
        queue.put({"ok": False, "error": exc.__class__.__name__, "message": str(exc)})
    finally:
        client.close()


def _run_workers(uri: str, database: str, operation: str, payloads: list[dict]) -> list[dict]:
    context = multiprocessing.get_context("spawn")
    queue = context.Queue()
    processes = [context.Process(target=_credential_worker, args=(uri, database, operation, payload, queue)) for payload in payloads]
    for process in processes:
        process.start()
    results = [queue.get(timeout=30) for _ in processes]
    for process in processes:
        process.join(timeout=10)
        assert process.exitcode == 0
    return results


def test_authenticated_credential_import_reload_and_report(isolated_mongo, monkeypatch, tmp_path):
    _client, database = isolated_mongo
    assert database.lower() != "acds"
    monkeypatch.setenv("INCIDENT_REPORTS_DIR", str(tmp_path / "reports"))
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    actor = {"id": "credential-analyst", "email": "credential-analyst@example.test", "role": "analyst"}
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    records = [_record(index, base + timedelta(seconds=index * 10)) for index in range(12)]
    payload = {
        "schema_version": "1.0",
        "import_id": "credential-mongo-acceptance-1",
        "source": "synthetic-idp",
        "provenance": {"test": "credential-workflow-mongo"},
        "records": records,
    }

    imported, idempotent = service.import_batch(payload, actor, event_kind="credential_login")
    assert idempotent is False
    assert imported["event_kind"] == "credential_login"
    assert imported["summary"]["completed"] + imported["summary"]["duplicate"] == 12
    case_id = next(item["case_id"] for item in imported["records"] if item.get("case_id"))
    case = service.get(case_id)
    assert case["case_type"] == "credential_stuffing"
    assert case["event"]["source_event_id"] in {f"credential-event-{index}" for index in range(12)}
    # A fresh detector reloads naive UTC from Mongo; identical aware UTC
    # input must remain idempotent, and changed content must still conflict.
    replay_detector = CredentialStuffingService()
    replay_detector.process_login_event(case['event'])
    assert _client[database]['credential_login_events'].count_documents({}) == 12
    with pytest.raises(ValueError, match='different login content'):
        replay_detector.process_login_event({**case['event'], 'account': 'changed@example.test'})
    assert case["evidence"]["window_minutes"] == 5
    assert "do not confirm account compromise" in case["evidence"]["limitations"][0].lower()

    repeated, repeated_idempotent = service.import_batch(payload, actor, event_kind="credential_login")
    assert repeated_idempotent is True
    assert repeated["records"] == imported["records"]

    reloaded = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    reloaded_case = reloaded.get(case_id)
    assert reloaded_case["case_id"] == case_id
    assert reloaded_case["evidence"]["observed_facts"]
    report_case = reloaded.generate_report(case_id, actor)
    assert report_case["report"]["status"] == "generated"
    assert report_case["report"]["report_id"]

    indexes = reloaded.store._require_collection("phishing_investigations").index_information()
    assert any("credential_episode" in name for name in indexes)
    event_indexes = reloaded.store._require_collection("credential_login_events").index_information()
    assert any("credential_event_id_unique" == name for name in event_indexes)


def test_credential_concurrent_imports_windows_and_conflicts(isolated_mongo):
    _client, database = isolated_mongo
    uri = os.environ["ACDS_MONGO_TEST_URI"]
    prefix = uuid.uuid4().hex[:10]
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    records = [_record(index, base + timedelta(seconds=index * 10)) for index in range(12)]
    payload = {"schema_version": "1.0", "import_id": f"credential-race-{prefix}", "source": f"synthetic-idp-{prefix}", "provenance": {"test": "race"}, "records": records}

    results = _run_workers(uri, database, "import", [payload, payload])
    assert all(result["ok"] for result in results), results
    cases = _client[database]["phishing_investigations"].find({"case_type": "credential_stuffing"})
    events = _client[database]["credential_login_events"].find({"event_id": {"$regex": f"^evt_"}})
    assert len(list(cases)) == 1
    assert _client[database]["credential_login_events"].count_documents({}) == 12
    assert _client[database]["phishing_investigations"].count_documents({"case_type": "credential_stuffing"}) == 1

    changed = {**payload, "import_id": f"credential-conflict-{prefix}", "records": [{**records[0], "source_ip": "203.0.113.99"}]}
    conflict, _ = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo")).import_batch(changed, {"id": "credential-worker", "email": "credential-worker@example.test", "role": "analyst"}, event_kind="credential_login")
    assert conflict["summary"]["conflict"] == 1

    window_source = f"synthetic-window-{prefix}"
    first_batch = {**payload, "import_id": f"credential-window-a-{prefix}", "source": window_source, "records": records[:8]}
    second_batch = {**payload, "import_id": f"credential-window-b-{prefix}", "source": window_source, "records": list(reversed(records[4:]))}
    # Both batches share the same source namespace and event-time window. They
    # overlap and run in independent processes; the second is out of order.
    window_results = _run_workers(uri, database, "import", [first_batch, second_batch])
    assert all(result["ok"] for result in window_results), window_results
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    case = next(item for item in _client[database]["phishing_investigations"].find({"case_type": "credential_stuffing", "event.source": window_source}))
    assert case["evidence"]["observed_facts"]["failed_attempts_from_ip"] >= 10
    assert _client[database]["credential_login_events"].count_documents({}) == 24


def test_credential_assignment_approval_execution_races_and_proposal_binding(isolated_mongo):
    _client, database = isolated_mongo
    uri = os.environ["ACDS_MONGO_TEST_URI"]
    prefix = uuid.uuid4().hex[:10]
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    records = [_record(index, base + timedelta(seconds=index * 10)) for index in range(12)]
    actor = {"id": "credential-admin", "email": "credential-admin@example.test", "role": "admin"}
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    imported, _ = service.import_batch({"schema_version": "1.0", "import_id": f"credential-race-case-{prefix}", "source": f"synthetic-case-{prefix}", "records": records}, actor, event_kind="credential_login")
    case_id = next(item["case_id"] for item in imported["records"] if item.get("case_id"))
    assignments = [{"case_id": case_id, "assignee": {"id": f"analyst-{index}", "email": f"analyst-{index}@example.test", "role": "analyst"}, "expected_version": 0} for index in (1, 2)]
    assignment_results = _run_workers(uri, database, "assign", assignments)
    assert sum(result["ok"] for result in assignment_results) == 1
    assert sum(result.get("error") == "StateConflict" for result in assignment_results) == 1

    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    service.decide(case_id, "true_positive", "Synthetic failed-login episode", actor)
    approved = service.approve_response(case_id, True, actor, expected_proposal_version=1)
    assert approved["response"]["approved_proposal_version"] == 1
    _client[database]["phishing_investigations"].update_one({"case_id": case_id}, {"$set": {"response.proposed_actions": ["changed_after_approval"]}})
    with pytest.raises(Exception) as changed:
        service.execute_response(case_id, actor)
    assert changed.value.__class__.__name__ == "StateConflict"
    _client[database]["phishing_investigations"].update_one({"case_id": case_id}, {"$set": {"response.proposed_actions": approved["response"]["proposed_actions"]}})
    execution_results = _run_workers(uri, database, "execute", [{"case_id": case_id}, {"case_id": case_id}])
    assert sum(result["ok"] for result in execution_results) == 1
    final = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo")).get(case_id)
    assert final["response"]["status"] == "simulated_completed"
    assert len(final["response"]["history"]) == 1


def test_credential_backup_restore_replay_and_historical_approval_safety(isolated_mongo, monkeypatch, tmp_path):
    client, database = isolated_mongo
    prefix = uuid.uuid4().hex[:10]
    report_source = tmp_path / "source-reports"
    report_source.mkdir()
    (report_source / "credential-report.pdf").write_bytes(b"%PDF-1.4 credential synthetic report\n")
    (report_source / "reports_metadata.json").write_text("[]", encoding="utf-8")
    report_id = f"credential-report-{prefix}"
    actor = {"id": "credential-admin", "email": "credential-admin@example.test", "role": "admin"}
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    base = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    records = [_record(index, base + timedelta(seconds=index * 10)) for index in range(12)]
    payload = {"schema_version": "1.0", "import_id": f"credential-backup-{prefix}", "source": f"synthetic-backup-{prefix}", "records": records}
    imported, _ = service.import_batch(payload, actor, event_kind="credential_login")
    case_id = next(item["case_id"] for item in imported["records"] if item.get("case_id"))
    service.decide(case_id, "true_positive", "Synthetic review", actor)
    service.approve_response(case_id, True, actor, expected_proposal_version=1)
    case = service.get(case_id)
    client[database]["incident_reports"].insert_one({"report_id": report_id, "threat_id": case_id, "filename": "credential-report.pdf", "filepath": str(report_source / "credential-report.pdf")})
    (report_source / "reports_metadata.json").write_text("[{\"report_id\": \"" + report_id + "\", \"threat_id\": \"" + case_id + "\", \"filename\": \"credential-report.pdf\"}]", encoding="utf-8")
    backup_dir = tmp_path / "backup"
    owner = f"credential-backup-{prefix}"
    acquire_quiescence(client, database, owner=owner, timeout_seconds=5)
    try:
        with pytest.raises(BackupError):
            CredentialStuffingService().process_login_event(_record(99, base + timedelta(seconds=20)))
        manifest = create_mongo_backup(client, database, str(backup_dir), str(report_source), live_writes_quiesced=True, quiescence_owner=owner)
    finally:
        release_quiescence(client, database, owner=owner)
    assert "credential_events" in manifest["scope"]["collections"]
    target_db = f"acds_acceptance_restore_{prefix}"
    restored_reports = tmp_path / "restored-reports"
    restored = restore_mongo_backup(client, str(backup_dir), target_db, str(restored_reports), application_database="acds")
    assert restored["passed"] is True, restored
    assert client[target_db]["credential_login_events"].count_documents({}) == 12
    monkeypatch.setattr(credential_module, "get_collection", lambda name: client[target_db][name])
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[target_db][name])
    restored_service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    replayed, replay_idempotent = restored_service.import_batch(payload, actor, event_kind="credential_login")
    assert replay_idempotent is True
    assert replayed["records"] == imported["records"]
    # The restored case is intentionally response_pending. The prior approval
    # remains evidence, but it cannot authorize execution after restore.
    restored_case = client[target_db]["phishing_investigations"].find_one({"case_id": case_id})
    assert restored_case["status"] == "response_pending"
    assert restored_case["response"]["previous_approval"]["approved"] is True
    assert restored_case["response"].get("execution") is None

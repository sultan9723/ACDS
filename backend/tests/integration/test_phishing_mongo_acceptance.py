"""Opt-in Mongo acceptance tests for the existing phishing investigation store.

These tests intentionally use a unique collection in an explicitly supplied
test database. They never drop collections or delete records. They refuse to
run when the supplied database is the configured application database.
"""

from __future__ import annotations

import multiprocessing
import os
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import pytest
from pymongo import MongoClient
from services import phishing_investigation_service as investigation_module


pytestmark = pytest.mark.integration


class MongoFakeDetectionAgent:
    VERSION = "mongo-acceptance-detector-1"


class MongoFakeOrchestrator:
    detection_agent = MongoFakeDetectionAgent()

    def process_email(self, content, email_id, include_response=True):
        flagged = "verify" in content.lower() or "password" in content.lower()
        return {
            "report_id": f"report-{email_id}",
            "lifecycle_trace": {"state": "completed"},
            "pipeline_results": {
                "detection": {
                    "status": "completed",
                    "is_phishing": flagged,
                    "confidence": 0.98 if flagged else 0.02,
                    "risk_score": 98 if flagged else 2,
                    "severity": "HIGH" if flagged else "LOW",
                    "model_used": False,
                },
                "explainability": {
                    "status": "completed",
                    "explanation": "Acceptance evidence",
                    "evidence": ["verify"] if flagged else [],
                    "iocs": {},
                    "keyword_analysis": {},
                },
            },
        }



class SlowMongoFakeOrchestrator(MongoFakeOrchestrator):
    def process_email(self, content, email_id, include_response=True):
        time.sleep(2)
        return super().process_email(content, email_id, include_response)


class LeaseExpiryMongoFakeOrchestrator(MongoFakeOrchestrator):
    def __init__(self, started_event=None):
        self.started_event = started_event

    def process_email(self, content, email_id, include_response=True):
        if self.started_event is not None:
            self.started_event.set()
        time.sleep(7)
        return super().process_email(content, email_id, include_response)

def _mongo_worker(uri: str, database: str, collection_name: str, operation: str, payload: Dict[str, Any], queue, started_event=None):
    """Run a service operation in a separate process, bypassing shared locks."""
    from services import phishing_investigation_service as module

    client = MongoClient(uri, serverSelectionTimeoutMS=2000)
    module.COLLECTION = collection_name
    module.IMPORT_COLLECTION = f"{collection_name}_imports"
    module.get_collection = lambda name: client[database][name]
    store = module.PhishingInvestigationStore(persistence_mode="mongo")
    claim_marker = payload.get("_claim_marker")
    if claim_marker:
        original_claim = store.claim_import_record
        def claim_with_signal(*args, **kwargs):
            claimed = original_claim(*args, **kwargs)
            if claimed:
                Path(claim_marker).write_text("claimed", encoding="utf-8")
            return claimed
        store.claim_import_record = claim_with_signal
    service = module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: LeaseExpiryMongoFakeOrchestrator(started_event) if operation == "resume_lease_expiry" else (SlowMongoFakeOrchestrator() if operation == "resume_slow" else MongoFakeOrchestrator()))
    actor = payload.pop("actor", {"id": "mongo-admin", "email": "mongo-admin@example.test", "role": "admin"})
    try:
        if operation == "submit":
            value = service.submit(payload, actor)
        elif operation == "assign":
            value = service.assign(payload["case_id"], payload["assignee"], payload["expected_version"], actor)
        elif operation == "execute":
            value = service.execute_response(payload["case_id"], actor)
        elif operation == "get":
            value = service.get(payload["case_id"])
        elif operation in {"resume", "resume_slow", "resume_lease_expiry"}:
            if payload.get("_wait_for_expiry"):
                expiry_deadline = time.monotonic() + 15
                while time.monotonic() < expiry_deadline:
                    document = client[database][module.IMPORT_COLLECTION].find_one(
                        {"import_id": payload["import_id"]},
                        {"records.state": 1, "records.lease_at": 1},
                    )
                    record = (document or {}).get("records", [{}])[0]
                    lease_at = record.get("lease_at")
                    if lease_at:
                        parsed = datetime.fromisoformat(str(lease_at).replace("Z", "+00:00"))
                        if (datetime.now(timezone.utc) - parsed.astimezone(timezone.utc)).total_seconds() >= module.IMPORT_LEASE_SECONDS:
                            break
                    time.sleep(0.1)
                else:
                    raise TimeoutError("durable import lease did not expire before recovery deadline")
            value = service.resume_import(payload["import_id"], actor)
        elif operation == "interrupt_before":
            def interrupt_before_processing(*args, **kwargs):
                raise SystemExit(21)
            service._process_import = interrupt_before_processing
            value = service.import_batch(payload["import_payload"], actor)
        elif operation == "interrupt_after_record":
            original = store.update_import_record
            calls = [0]
            def save_then_interrupt(*args, **kwargs):
                result = original(*args, **kwargs)
                calls[0] += 1
                if calls[0] == 1:
                    raise SystemExit(22)
                return result
            store.update_import_record = save_then_interrupt
            value = service.import_batch(payload["import_payload"], actor)
        elif operation == "interrupt_after_case":
            original = store.update_import_record
            def interrupt_before_result(*args, **kwargs):
                raise SystemExit(23)
            store.update_import_record = interrupt_before_result
            value = service.import_batch(payload["import_payload"], actor)
        elif operation == "interrupt_before_completion":
            original = store.update_import
            def interrupt_before_final(import_id, updates):
                if updates.get("status") in {"completed", "partial"}:
                    raise SystemExit(24)
                return original(import_id, updates)
            store.update_import = interrupt_before_final
            value = service.import_batch(payload["import_payload"], actor)
        else:
            raise ValueError(operation)
        queue.put({"ok": True, "operation": operation, "pid": os.getpid(), "value": value})
    except Exception as exc:  # return typed failure for race assertions
        queue.put({"ok": False, "operation": operation, "pid": os.getpid(), "error": exc.__class__.__name__, "message": str(exc)})
    finally:
        client.close()


@pytest.fixture()
def mongo_acceptance(monkeypatch):
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        pytest.skip("Mongo acceptance is opt-in: set ACDS_MONGO_ACCEPTANCE=1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    database = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not database:
        pytest.skip("Set ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB for Mongo acceptance")

    app_uri = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    app_database = os.getenv("DB_NAME", "acds")
    try:
        from config.settings import DB_NAME as configured_db, MONGO_URI as configured_uri

        app_database = configured_db
        app_uri = configured_uri
    except ImportError:
        pass
    if uri.rstrip("/") == app_uri.rstrip("/") and database == app_database:
        pytest.fail("Refusing Mongo acceptance: test target is the configured application database")

    client = MongoClient(uri, serverSelectionTimeoutMS=1000)
    try:
        client.admin.command("ping")
    except Exception as exc:
        client.close()
        pytest.skip(f"Configured Mongo test database is unavailable: {exc.__class__.__name__}")

    collection_name = f"phishing_acceptance_{uuid.uuid4().hex}"
    monkeypatch.setattr(investigation_module, "COLLECTION", collection_name)
    import_collection_name = f"{collection_name}_imports"
    monkeypatch.setattr(investigation_module, "IMPORT_COLLECTION", import_collection_name)
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: client[database][name])
    store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    service = investigation_module.PhishingInvestigationService(store=store, orchestrator_factory=lambda: MongoFakeOrchestrator())
    yield {"client": client, "database": database, "collection": collection_name, "import_collection": import_collection_name, "store": store, "service": service, "uri": uri}
    # Deliberately do not drop the unique acceptance collection or its records.
    client.close()


def _submit_payload(event_id: str, content: str = "verify your password"):
    return {"event_id": event_id, "source": "mongo_acceptance", "subject": event_id, "content": content}


def _run_interrupt(context, uri, database, collection_name, operation, payload):
    queue = context.Queue()
    process = context.Process(target=_mongo_worker, args=(uri, database, collection_name, operation, payload, queue))
    process.start()
    process.join(15)
    if process.is_alive():
        process.terminate()
        process.join(2)
        raise AssertionError(f"interruption process timed out: {operation}")
    assert process.exitcode in {21, 22, 23, 24}, (operation, process.exitcode)

def _run_processes(context, args_list):
    queue = context.Queue()
    processes = [context.Process(target=_mongo_worker, args=(*args, queue)) for args in args_list]
    for process in processes:
        process.start()
    results = []
    for process in processes:
        process.join(15)
        if process.is_alive():
            process.terminate()
            process.join(2)
            results.append({"ok": False, "error": "ProcessTimeout"})
        else:
            results.append(queue.get(timeout=3))
    return results


def _run_staggered(context, first_args, second_args, claim_timeout_seconds=20):
    queue = context.Queue()
    marker = Path(tempfile.gettempdir()) / f"acds-recovery-{uuid.uuid4().hex}.claimed"
    first_payload = dict(first_args[-1])
    first_payload["_claim_marker"] = str(marker)
    first_args = (*first_args[:-1], first_payload)
    first = context.Process(target=_mongo_worker, args=(*first_args, queue))
    first.start()
    deadline = time.monotonic() + claim_timeout_seconds
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.5)
    if not marker.exists():
        if first.is_alive():
            first.terminate()
            first.join(2)
        raise AssertionError("first recovery worker did not reach atomic claim before deadline")
    second_marker = Path(tempfile.gettempdir()) / f"acds-recovery-{uuid.uuid4().hex}.new-owner"
    second_payload = dict(second_args[-1])
    second_payload["_claim_marker"] = str(second_marker)
    second_payload["_wait_for_expiry"] = True
    second_args = (*second_args[:-1], second_payload)
    second = context.Process(target=_mongo_worker, args=(*second_args, queue))
    second.start()
    claim_deadline = time.monotonic() + 8
    while not second_marker.exists() and time.monotonic() < claim_deadline:
        time.sleep(0.1)
    if not second_marker.exists():
        if second.is_alive():
            second.terminate()
            second.join(2)
        if first.is_alive():
            first.terminate()
            first.join(2)
        raise AssertionError(f"new recovery worker did not claim expired lease; first_exit={first.exitcode}; second_exit={second.exitcode}")
    for process in (first, second):
        process.join(20)
        if process.is_alive():
            process.terminate()
            process.join(2)
            raise AssertionError(f"staggered recovery process timed out; exit_codes={[item.exitcode for item in (first, second)]}")
    return [queue.get(timeout=3), queue.get(timeout=3)]

def test_mongo_unique_indexes_and_fresh_instance_reload(mongo_acceptance):
    service = mongo_acceptance["service"]
    created = service.submit(_submit_payload("mongo-reload"), {"id": "admin-1", "email": "admin@example.test", "role": "admin"})
    fresh_store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    reloaded = fresh_store.get(created["case_id"])
    assert reloaded["event"]["event_id"] == "mongo-reload"
    assert reloaded["detection"]["status"] == "completed"
    assert reloaded["evidence"]["items"] == ["verify"]
    assert reloaded["owner"]["email"] == "admin@example.test"
    assert reloaded["report_id"] == "report-mongo-reload"
    assert {entry["event_type"] for entry in reloaded["audit_events"]} >= {"submission_received", "detection_completed"}

    context = multiprocessing.get_context("spawn")
    process_results = _run_processes(context, [(mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "get", {"case_id": created["case_id"]})])
    assert process_results[0]["ok"] is True, process_results
    assert process_results[0]["value"]["case_id"] == created["case_id"]
    assert process_results[0]["value"]["evidence"]["items"] == ["verify"]

    indexes = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]].index_information()
    unique_fields = {tuple(spec["key"]): spec.get("unique") for spec in indexes.values()}
    assert unique_fields.get((("case_id", 1),)) is True
    assert unique_fields.get((("event.event_id", 1),)) is True


def test_mongo_write_reuses_migration_named_indexes(mongo_acceptance):
    """A migrated collection must not be recreated under generated names."""
    collection = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]]
    collection.create_index("case_id", unique=True, name="investigation_case_id")
    collection.create_index("event.event_id", unique=True, name="investigation_event_id")

    created = mongo_acceptance["service"].submit(
        _submit_payload("mongo-migrated-index-write"),
        {"id": "admin-1", "email": "admin@example.test", "role": "admin"},
    )
    assert created["event"]["event_id"] == "mongo-migrated-index-write"
    assert {item["name"] for item in collection.list_indexes()} >= {
        "investigation_case_id",
        "investigation_event_id",
    }


def test_mongo_process_races_are_idempotent_and_conflicting(mongo_acceptance):
    context = multiprocessing.get_context("spawn")
    args = [(mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "submit", _submit_payload("mongo-race"),),
            (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "submit", _submit_payload("mongo-race"),)]
    results = _run_processes(context, args)
    assert all(result["ok"] for result in results), results
    assert len({result["value"]["case_id"] for result in results}) == 1
    assert mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]].count_documents({"event.event_id": "mongo-race"}) == 1

def test_mongo_different_content_returns_event_conflict(mongo_acceptance):
    from fastapi.testclient import TestClient
    from api.routes import threats
    from main import app
    service = mongo_acceptance["service"]
    service.submit(_submit_payload("mongo-conflict", "verify account"), {"id": "admin-1", "email": "admin@example.test", "role": "admin"})
    with pytest.raises(investigation_module.EventConflict):
        service.submit(_submit_payload("mongo-conflict", "weekly schedule"), {"id": "admin-2", "email": "other@example.test", "role": "admin"})
    app.dependency_overrides[threats.get_current_user] = lambda: {"id": "admin-1", "email": "admin@example.test", "role": "admin"}
    original_service_factory = threats.get_phishing_investigation_service
    threats.get_phishing_investigation_service = lambda: service
    try:
        response = TestClient(app).post("/api/v1/threats/investigations", json=_submit_payload("mongo-conflict", "another payload"))
        assert response.status_code == 409, response.text
    finally:
        threats.get_phishing_investigation_service = original_service_factory
        app.dependency_overrides.clear()


def test_mongo_assignment_race_and_failure_consistency(mongo_acceptance, monkeypatch):
    service = mongo_acceptance["service"]
    created = service.submit(_submit_payload("mongo-assignment"), {"id": "admin-1", "email": "admin@example.test", "role": "admin"})
    assignees = [
        {"id": "analyst-1", "email": "analyst1@example.test", "role": "analyst"},
        {"id": "analyst-2", "email": "analyst2@example.test", "role": "analyst"},
    ]
    context = multiprocessing.get_context("spawn")
    args = [(mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "assign", {"case_id": created["case_id"], "assignee": assignee, "expected_version": 0},) for assignee in assignees]
    results = _run_processes(context, args)
    assert sum(result["ok"] for result in results) == 1, results
    assert sum(result.get("error") == "StateConflict" for result in results) == 1, results
    assigned = investigation_module.PhishingInvestigationStore(persistence_mode="mongo").get(created["case_id"])
    assert assigned["assignment_version"] == 1
    assert len([entry for entry in assigned["audit_events"] if entry["event_type"] == "case_assignment_changed"]) == 1

    real_collection = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]]

    class FailingCollection:
        def __getattr__(self, name):
            return getattr(real_collection, name)

        def update_one(self, *args, **kwargs):
            raise RuntimeError("injected Mongo write failure")

    monkeypatch.setattr(investigation_module, "get_collection", lambda name: FailingCollection())
    with pytest.raises(investigation_module.PersistenceUnavailable):
        service.assign(created["case_id"], {"id": "analyst-3", "email": "analyst3@example.test", "role": "analyst"}, 1, {"id": "admin-1", "email": "admin@example.test", "role": "admin"})
    monkeypatch.setattr(investigation_module, "get_collection", lambda name: mongo_acceptance["client"][mongo_acceptance["database"]][name])
    restored = investigation_module.PhishingInvestigationStore(persistence_mode="mongo").get(created["case_id"])
    assert restored["assignment_version"] == 1
    assert restored["owner"]["email"] in {"analyst1@example.test", "analyst2@example.test"}
    assert len([entry for entry in restored["audit_events"] if entry["event_type"] == "case_assignment_changed"]) == 1


def test_mongo_response_race_has_one_execution(mongo_acceptance):
    service = mongo_acceptance["service"]
    actor = {"id": "admin-1", "email": "admin@example.test", "role": "admin"}
    created = service.submit(_submit_payload("mongo-response"), actor)
    service.decide(created["case_id"], "true_positive", "confirmed", actor)
    service.approve_response(created["case_id"], True, actor)
    context = multiprocessing.get_context("spawn")
    args = [(mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "execute", {"case_id": created["case_id"]},),
            (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "execute", {"case_id": created["case_id"]},)]
    results = _run_processes(context, args)
    assert sum(result["ok"] for result in results) == 1, results
    assert sum(result.get("error") in {"StateConflict", "ValueError"} for result in results) == 1, results
    final = investigation_module.PhishingInvestigationStore(persistence_mode="mongo").get(created["case_id"])
    assert final["status"] == "response_completed"
    assert len(final["response"]["history"]) == 1
    assert len([entry for entry in final["audit_events"] if entry["event_type"] == "simulated_response_execution"]) == 1

def test_mongo_email_import_persists_and_retries(mongo_acceptance):
    service = mongo_acceptance["service"]
    payload = {
        "schema_version": "1.0",
        "import_id": "mongo-import-1",
        "source": "mongo-json-source",
        "provenance": {"format": "acds.email.batch"},
        "records": [{"source_record_id": "source-mail-1", "event_time": "2026-01-01T12:00:00Z", "sender": "sender@example.test", "subject": "Verify", "content": "verify your password", "metadata": {}}],
    }
    actor_value = {"id": "admin-1", "email": "admin@example.test", "role": "admin"}
    imported, idempotent = service.import_batch(payload, actor_value)
    assert idempotent is False
    assert imported["status"] == "completed"
    assert imported["summary"] == {"total": 1, "completed": 1, "duplicate": 0, "conflict": 0, "failed": 0}
    assert imported["records"][0]["case_id"]
    retried, idempotent = service.import_batch(payload, actor_value)
    assert idempotent is True
    assert retried["records"] == imported["records"]
    fresh_store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    persisted_import = fresh_store.find_import("mongo-import-1")
    assert persisted_import["summary"]["completed"] == 1
    persisted_case = fresh_store.get(imported["records"][0]["case_id"])
    assert persisted_case["event"]["source_namespace"] == "mongo-json-source::json_batch"
    assert persisted_case["event"]["source_record_id"] == "source-mail-1"
    assert persisted_case["report_id"] == "report-source-mail-1"

def _recovery_payload(import_id: str, count: int = 2):
    return {
        "schema_version": "1.0",
        "import_id": import_id,
        "source": "mongo-recovery-source",
        "provenance": {"format": "acds.email.batch", "test": "interruption-recovery"},
        "records": [
            {"source_record_id": f"{import_id}-mail-{index}", "event_time": "2026-01-01T12:00:00Z", "sender": "sender@example.test", "subject": f"Recovery {index}", "content": "verify your password" if index == 0 else "weekly update", "metadata": {}}
            for index in range(count)
        ],
    }


def _raw_import(mongo_acceptance, import_id: str):
    return mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["import_collection"]].find_one({"import_id": import_id})


def _age_processing_leases(mongo_acceptance, import_id: str):
    collection = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["import_collection"]]
    collection.update_one(
        {"import_id": import_id},
        {"$set": {"records.$[record].lease_at": "2000-01-01T00:00:00+00:00"}},
        array_filters=[{"record.state": "processing"}],
    )


def _assert_recovered_import(mongo_acceptance, import_id: str, expected_outcomes):
    fresh_store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    persisted = fresh_store.find_import(import_id)
    assert persisted["status"] == "completed", {"status": persisted.get("status"), "summary": persisted.get("summary"), "outcomes": [record.get("outcome") for record in persisted.get("records", [])], "errors": [record.get("error") for record in persisted.get("records", [])], "record_ids": [(record.get("source_record_id"), record.get("event_id")) for record in persisted.get("records", [])], "matching_cases": [(doc.get("event", {}).get("event_id"), doc.get("event", {}).get("source_record_id"), doc.get("event", {}).get("subject")) for doc in mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]].find({"event.event_id": {"$in": [record.get("event_id") for record in persisted.get("records", [])]}}, {"event.event_id": 1, "event.source_record_id": 1, "event.subject": 1})]}
    assert [record.get("outcome") for record in persisted["records"]] == expected_outcomes
    public = fresh_store.find_import(import_id)
    for record in persisted["records"]:
        case = fresh_store.get(record["case_id"])
        assert case["evidence"]
        assert case["response"]["status"] == "not_proposed"
    return persisted


def test_mongo_import_recovers_each_interruption_boundary(mongo_acceptance):
    context = multiprocessing.get_context("spawn")
    actor = {"id": "mongo-admin", "email": "mongo-admin@example.test", "role": "admin"}
    boundaries = [
        ("before", "interrupt_before", 2, ["completed", "completed"]),
        ("after-record", "interrupt_after_record", 2, ["completed", "completed"]),
        ("after-case", "interrupt_after_case", 1, ["duplicate"]),
        ("before-completion", "interrupt_before_completion", 2, ["completed", "completed"]),
    ]
    selected_boundary = os.getenv("ACDS_RECOVERY_BOUNDARY")
    if selected_boundary:
        boundaries = [boundary for boundary in boundaries if boundary[0] == selected_boundary]
        assert boundaries, selected_boundary
    for suffix, operation, count, expected in boundaries:
        import_id = f"mongo-recovery-{suffix}-{uuid.uuid4().hex}"
        payload = _recovery_payload(import_id, count)
        _run_interrupt(context, mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], operation, {"import_payload": payload, "actor": actor})
        interrupted = _raw_import(mongo_acceptance, import_id)
        assert interrupted["status"] == "processing"
        if suffix == "before":
            assert all(record["state"] == "pending" for record in interrupted["records"])
        elif suffix == "after-record":
            assert interrupted["records"][0]["state"] == "completed"
            assert interrupted["records"][1]["state"] == "pending"
        elif suffix == "after-case":
            assert interrupted["records"][0]["state"] == "processing"
            assert mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]].count_documents({"event.event_id": interrupted["records"][0]["event_id"]}) == 1
            _age_processing_leases(mongo_acceptance, import_id)
        else:
            assert all(record["state"] == "completed" for record in interrupted["records"])
        resumed = _run_processes(context, [(mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "resume", {"import_id": import_id, "actor": actor})])
        assert resumed[0]["ok"] is True, resumed
        _assert_recovered_import(mongo_acceptance, import_id, expected)


def test_mongo_import_retry_conflict_and_concurrent_resume_are_safe(mongo_acceptance):
    context = multiprocessing.get_context("spawn")
    actor = {"id": "mongo-admin", "email": "mongo-admin@example.test", "role": "admin"}
    import_id = f"mongo-recovery-race-{uuid.uuid4().hex}"
    payload = _recovery_payload(import_id, 1)
    _run_interrupt(context, mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "interrupt_before", {"import_payload": payload, "actor": actor})
    results = _run_processes(context, [
        (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "resume_slow", {"import_id": import_id, "actor": actor}),
        (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "resume_slow", {"import_id": import_id, "actor": actor}),
    ])
    assert all(result["ok"] for result in results), results
    fresh_store = investigation_module.PhishingInvestigationStore(persistence_mode="mongo")
    final = fresh_store.find_import(import_id)
    assert final["status"] == "completed"
    assert final["summary"]["completed"] == 1
    event_id = final["records"][0]["event_id"]
    collection = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]]
    assert collection.count_documents({"event.event_id": event_id}) == 1
    assert len([entry for entry in final["audit_events"] if entry["event_type"] == "import_completed"]) == 1
    before_retry_count = collection.count_documents({"event.event_id": event_id})
    retried, idempotent = mongo_acceptance["service"].import_batch(payload, actor)
    assert idempotent is True
    assert retried["status"] == "completed"
    assert collection.count_documents({"event.event_id": event_id}) == before_retry_count
    changed = _recovery_payload(import_id, 1)
    changed["records"][0]["content"] = "changed content under same identity"
    with pytest.raises(investigation_module.EventConflict):
        mongo_acceptance["service"].import_batch(changed, actor)

def test_mongo_stale_worker_cannot_overwrite_newer_recovery(mongo_acceptance):
    context = multiprocessing.get_context("spawn")
    actor = {"id": "mongo-admin", "email": "mongo-admin@example.test", "role": "admin"}
    import_id = f"mongo-recovery-stale-{uuid.uuid4().hex}"
    payload = _recovery_payload(import_id, 1)
    _run_interrupt(context, mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "interrupt_before", {"import_payload": payload, "actor": actor})
    args = (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "resume_lease_expiry", {"import_id": import_id, "actor": actor})
    newer_args = (mongo_acceptance["uri"], mongo_acceptance["database"], mongo_acceptance["collection"], "resume", {"import_id": import_id, "actor": actor})
    results = _run_staggered(context, args, newer_args)
    assert sum(result["ok"] for result in results) == 1, results
    assert sum(result.get("error") == "StateConflict" for result in results) == 1, results
    final = investigation_module.PhishingInvestigationStore(persistence_mode="mongo").find_import(import_id)
    assert final["status"] == "completed"
    assert final["summary"]["completed"] == 1
    collection = mongo_acceptance["client"][mongo_acceptance["database"]][mongo_acceptance["collection"]]
    assert collection.count_documents({"event.event_id": final["records"][0]["event_id"]}) == 1

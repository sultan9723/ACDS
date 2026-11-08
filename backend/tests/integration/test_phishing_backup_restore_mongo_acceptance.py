"""Opt-in real-Mongo backup/restore acceptance for the phishing workflow."""

from __future__ import annotations

import copy
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import uuid
from pathlib import Path

import pytest
from bson import ObjectId
from bson import json_util
from pymongo import MongoClient

from backend.services.phishing_backup_restore import (
    BackupValidationError,
    UnsafeBackupTarget,
    create_mongo_backup,
    acquire_quiescence,
    recover_quiescence,
    release_quiescence,
    restore_mongo_backup,
)
from backend.database.migrations.versions.v013_phishing_knowledge_runbook import PhishingKnowledgeRunbook
from backend.services.phishing_knowledge_service import PhishingKnowledgeService


pytestmark = pytest.mark.integration


@pytest.fixture()
def isolated_mongo():
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        pytest.skip("Mongo acceptance is opt-in: set ACDS_MONGO_ACCEPTANCE=1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    database = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not database:
        pytest.skip("Set ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB for Mongo acceptance")
    if database.lower() == "acds":
        pytest.fail("Refusing backup acceptance target application database")
    client = MongoClient(uri, serverSelectionTimeoutMS=1500, connectTimeoutMS=1500)
    try:
        client[database].command("listCollections")
    except Exception as exc:
        client.close()
        pytest.skip(f"Configured Mongo test database is unavailable: {exc.__class__.__name__}")
    yield client, database
    client.close()


def _seed_source(client, database: str, reports_dir: Path, *, active_agent: bool = True) -> dict:
    reports_dir.mkdir()
    pdf = reports_dir / "incident_report_case-backup.pdf"
    pdf.write_bytes(b"%PDF-1.4 synthetic phishing backup report\n")
    report_id = "RPT-BACKUP-SYNTHETIC"
    marker = ObjectId()
    case = {
        "schema_version": "1.0",
        "case_id": "case-backup-synthetic",
        "correlation_id": "corr-backup-synthetic",
        "event": {"event_id": "evt-backup-synthetic", "source": "synthetic-backup", "subject": "Synthetic review", "content": "Synthetic content", "event_time": "2026-01-01T00:00:00+00:00"},
        "detection": {"status": "completed", "is_phishing": True, "severity": "HIGH", "mode": "heuristic", "detector_version": "test"},
        "evidence": {"items": ["synthetic indicator"], "nested_marker": marker, "explanation": "synthetic evidence"},
        "owner": {"user_id": "analyst-backup", "email": "analyst@example.test", "role": "analyst"},
        "status": "response_approved",
        "analyst_notes": [{"note": "synthetic note"}],
        "decision_history": [{"decision_id": "decision-backup", "decision": "true_positive", "actor": {"user_id": "analyst-backup"}}],
        "response": {
            "status": "approved",
            "proposal_version": 1,
            "proposed_actions": ["simulated_email_quarantine"],
            "approval": {"approved": True, "actor": {"user_id": "analyst-backup"}},
            "history": [],
        },
        "report_id": report_id,
        "created_at": "2026-01-01T00:00:00+00:00",
        "updated_at": "2026-01-01T00:00:01+00:00",
        "audit_events": [{"audit_id": "audit-case-backup", "event_type": "analyst_decision", "case_id": "case-backup-synthetic"}],
    }
    import_doc = {"schema_version": "1.0", "import_id": "import-backup-synthetic", "source": "synthetic-backup", "status": "completed", "records": [{"source_record_id": "source-1", "event_id": "evt-backup-synthetic", "outcome": "completed", "case_id": case["case_id"]}], "summary": {"total": 1, "completed": 1}}
    audit = {"audit_id": "audit-backup-separate", "case_id": case["case_id"], "event_id": case["event"]["event_id"], "actor": {"user_id": "analyst-backup"}, "outcome": "accepted"}
    knowledge = {
        "schema_version": "1.0",
        "runbook_id": "synthetic-phishing-account-verification",
        "version": 1,
        "title": "Synthetic backup runbook",
        "owner": {"user_id": "acds-release", "role": "system"},
        "source": {"type": "synthetic", "name": "Backup acceptance"},
        "approval_state": "approved",
        "review_date": "2027-05-09",
        "applicability": {"case_type": "phishing", "severities": ["HIGH"], "detector_statuses": ["completed"]},
        "guidance": [{"step_id": "review", "text": "Review synthetic evidence."}],
        "created_at": "2026-11-09T00:00:00+00:00",
        "approved_at": "2026-11-09T00:00:00+00:00",
        "approved_by": {"user_id": "acds-release", "role": "system"},
    }
    citation = {"runbook_id": knowledge["runbook_id"], "version": 1, "reference": f"runbook:{knowledge['runbook_id']}:v1"}
    agent_run = {"run_id": "agent-backup-synthetic", "case_id": case["case_id"], "actor_id": "analyst-backup", "status": "queued" if active_agent else "completed", "active": active_agent, "tool_calls": [{"tool": "lookup_phishing_runbook", "guidance_refs": [citation["reference"]]}], "knowledge_citations": [citation]}
    report = {"report_id": report_id, "threat_id": case["case_id"], "filename": pdf.name, "filepath": str(pdf), "generated_at": "2026-01-01T00:00:02+00:00", "severity": "HIGH"}
    db = client[database]
    db["phishing_investigations"].create_index("case_id", unique=True, name="investigation_case_id")
    db["phishing_investigations"].create_index("event.event_id", unique=True, name="investigation_event_id")
    db["phishing_investigation_audit"].create_index("case_id", name="investigation_audit_case_id")
    db["phishing_investigation_imports"].create_index("import_id", unique=True, name="import_id_unique")
    db["phishing_investigation_agent_runs"].create_index("run_id", unique=True, name="run_id_unique")
    db["phishing_knowledge_runbooks"].create_index([("runbook_id", 1), ("version", 1)], unique=True, name="knowledge_runbook_version_unique")
    db["incident_reports"].create_index("report_id", unique=True, name="report_id_unique")
    db["phishing_investigations"].insert_one(copy.deepcopy(case))
    db["phishing_investigation_imports"].insert_one(import_doc)
    db["phishing_investigation_audit"].insert_one(audit)
    db["phishing_investigation_agent_runs"].insert_one(agent_run)
    db["phishing_knowledge_runbooks"].insert_one(knowledge)
    db["incident_reports"].insert_one(report)
    # insert_one adds a real BSON _id to the supplied dictionary.  Metadata
    # must therefore use BSON-aware serialization and must not rely on the
    # stdlib encoder silently converting identifiers.
    assert "_id" in report
    (reports_dir / "reports_metadata.json").write_text(json_util.dumps([report], indent=2), encoding="utf-8")
    return {"case": case, "import": import_doc, "audit": audit, "agent": agent_run, "knowledge": knowledge, "report": report, "pdf_sha256": hashlib.sha256(pdf.read_bytes()).hexdigest(), "marker": marker}


def test_knowledge_migration_seeds_one_approved_applicable_runbook(isolated_mongo):
    client, _ = isolated_mongo
    database = "acds_knowledge_seed_" + uuid.uuid4().hex
    db = client[database]
    migration = PhishingKnowledgeRunbook()
    assert migration.up(db) is True
    assert migration.up(db) is True
    records = list(db["phishing_knowledge_runbooks"].find({"runbook_id": "synthetic-phishing-account-verification"}))
    assert len(records) == 1
    assert records[0]["approval_state"] == "approved"
    assert records[0]["source"]["type"] == "synthetic"
    assert records[0]["review_date"] == "2027-05-09"

    class DurableStore:
        is_durable = True
        _lock = threading.RLock()

        @staticmethod
        def _assert_writes_allowed(_collection):
            return None

        @staticmethod
        def _require_collection(name):
            return db[name]

    case = {"case_type": "phishing", "detection": {"status": "completed", "severity": "HIGH"}}
    current = PhishingKnowledgeService(DurableStore()).lookup_current(case, {"id": "analyst", "role": "analyst"})
    assert current["runbook_id"] == "synthetic-phishing-account-verification"
    assert current["version"] == 1
    service = PhishingKnowledgeService(DurableStore())
    admin = {"id": "knowledge-admin", "email": "knowledge-admin@example.test", "role": "admin"}
    second = service.create_version(
        "synthetic-phishing-account-verification",
        {
            "title": "Synthetic account-verification phishing triage v2",
            "source": {"type": "synthetic", "name": "Mongo acceptance", "reference": "v2"},
            "review_date": "2027-11-09",
            "applicability": {"case_type": "phishing", "severities": ["HIGH"], "detector_statuses": ["completed"]},
            "guidance": [{"step_id": "review-v2", "text": "Review the durable version-two synthetic guidance."}],
        },
        admin,
    )
    published = service.publish("synthetic-phishing-account-verification", second["version"], admin)
    assert published["version"] == 2
    assert service.lookup_current(case, admin)["version"] == 2
    assert service.resolve_historical("synthetic-phishing-account-verification", 1, admin)["approval_state"] == "retired"


def test_real_mongo_backup_restore_and_safety(isolated_mongo, tmp_path):
    client, source_db = isolated_mongo
    source_db = "acds_bkp_data_" + uuid.uuid4().hex
    source_reports = tmp_path / "source-reports"
    expected = _seed_source(client, source_db, source_reports)
    backup_dir = tmp_path / "backup"
    manifest = create_mongo_backup(client, source_db, str(backup_dir), str(source_reports))
    assert manifest["consistency"]["type"] == "non_atomic_logical_snapshot"
    assert manifest["scope"]["credentials_included"] is False
    assert manifest["scope"]["tokens_included"] is False

    target_db = "acds_backup_restore_" + uuid.uuid4().hex
    restored_reports = tmp_path / "restored-reports"
    verification = restore_mongo_backup(client, str(backup_dir), target_db, str(restored_reports))
    assert verification["passed"] is True
    restored = client[target_db]
    restored_case = restored["phishing_investigations"].find_one({"case_id": expected["case"]["case_id"]})
    assert restored_case["owner"] == expected["case"]["owner"]
    assert restored_case["decision_history"] == expected["case"]["decision_history"]
    assert restored_case["status"] == "response_pending"
    assert restored_case["response"]["status"] == "proposed"
    assert restored_case["response"]["restored_requires_reapproval"] is True
    assert restored_case["response"]["previous_approval"] == expected["case"]["response"]["approval"]
    assert isinstance(restored_case["evidence"]["nested_marker"], ObjectId)
    assert restored["phishing_investigation_imports"].find_one({"import_id": expected["import"]["import_id"]})
    assert restored["phishing_investigation_audit"].find_one({"audit_id": expected["audit"]["audit_id"]})
    restored_agent = restored["phishing_investigation_agent_runs"].find_one({"run_id": expected["agent"]["run_id"]})
    assert restored_agent["active"] is False
    assert restored_agent["status"] == "abandoned_after_restore"
    assert restored_agent["knowledge_citations"] == expected["agent"]["knowledge_citations"]
    restored_knowledge = restored["phishing_knowledge_runbooks"].find_one({"runbook_id": expected["knowledge"]["runbook_id"], "version": 1})
    assert restored_knowledge["guidance"] == expected["knowledge"]["guidance"]
    restored_report = restored["incident_reports"].find_one({"report_id": expected["report"]["report_id"]})
    assert restored_report["filepath"] == str(restored_reports / expected["report"]["filename"])
    assert hashlib.sha256((restored_reports / expected["report"]["filename"]).read_bytes()).hexdigest() == expected["pdf_sha256"]
    assert {item["name"] for item in restored["phishing_investigations"].list_indexes()} >= {"investigation_case_id", "investigation_event_id"}

    corrupt = tmp_path / "corrupt"
    shutil.copytree(backup_dir, corrupt)
    (corrupt / "collections/investigations.json").write_text("corrupt", encoding="utf-8")
    with pytest.raises(BackupValidationError, match="checksum"):
        restore_mongo_backup(client, str(corrupt), "acds_backup_corrupt_" + uuid.uuid4().hex, str(tmp_path / "corrupt-reports"))

    missing = tmp_path / "missing"
    shutil.copytree(backup_dir, missing)
    (missing / "reports/incident_report_case-backup.pdf").unlink()
    with pytest.raises(BackupValidationError, match="missing"):
        restore_mongo_backup(client, str(missing), "acds_backup_missing_" + uuid.uuid4().hex, str(tmp_path / "missing-reports"))

    invalid = tmp_path / "invalid"
    invalid.mkdir()
    (invalid / "manifest.json").write_text("{}", encoding="utf-8")
    with pytest.raises(BackupValidationError, match="Unsupported"):
        restore_mongo_backup(client, str(invalid), "acds_backup_invalid_" + uuid.uuid4().hex, str(tmp_path / "invalid-reports"))

    with pytest.raises(UnsafeBackupTarget):
        restore_mongo_backup(client, str(backup_dir), "acds", "unused-report-target")


def test_cli_quiesced_backup_validate_restore(isolated_mongo, tmp_path):
    client, configured_db = isolated_mongo
    source_db = "acds_bkp_cli_" + uuid.uuid4().hex
    source_reports = tmp_path / "source-reports"
    _seed_source(client, source_db, source_reports, active_agent=False)
    backup_dir = tmp_path / "cli-backup"
    restored_reports = tmp_path / "cli-restored-reports"
    target_db = "acds_restore_" + uuid.uuid4().hex
    env = os.environ.copy()
    env.update({"MONGO_URI": env["ACDS_MONGO_TEST_URI"], "DB_NAME": source_db, "PYTHONPATH": "backend"})
    script = str(Path(__file__).parents[2] / "scripts" / "phishing_backup.py")

    backup = subprocess.run([sys.executable, script, "backup", "--output", str(backup_dir), "--reports-dir", str(source_reports), "--quiesce-timeout", "5"], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
    assert backup.returncode == 0, backup.stderr
    assert "consistency=quiesced_logical_snapshot" in backup.stdout
    assert "password" not in (backup.stdout + backup.stderr).lower()

    repeated = subprocess.run([sys.executable, script, "backup", "--output", str(backup_dir), "--reports-dir", str(source_reports), "--quiesce-timeout", "5"], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
    assert repeated.returncode == 2
    assert "backup_command_failed=UnsafeBackupTarget" in repeated.stderr
    assert "password" not in (repeated.stdout + repeated.stderr).lower()

    validate = subprocess.run([sys.executable, script, "validate", "--backup-dir", str(backup_dir)], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
    assert validate.returncode == 0, validate.stderr
    assert "valid_backup=true" in validate.stdout

    restore = subprocess.run([sys.executable, script, "restore", "--backup-dir", str(backup_dir), "--database", target_db, "--reports-dir", str(restored_reports)], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
    assert restore.returncode == 0, restore.stderr
    assert "restore_complete=true" in restore.stdout

    restored_env = env | {"DB_NAME": target_db}
    approval_safety = subprocess.run(
        [
            sys.executable,
            "-c",
            """
from services.phishing_agent_store import PhishingAgentRunStore
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from services.phishing_knowledge_service import PhishingKnowledgeService
store = PhishingInvestigationStore(persistence_mode='mongo')
service = PhishingInvestigationService(store=store)
actor = {'id': 'restored-admin', 'email': 'restored-admin@example.test', 'role': 'admin'}
case_id = 'case-backup-synthetic'
historical = PhishingKnowledgeService(store).resolve_historical('synthetic-phishing-account-verification', 1, actor)
restored_run = PhishingAgentRunStore(store).find_agent_run('agent-backup-synthetic')
assert historical['version'] == 1
assert restored_run['knowledge_citations'][0]['reference'] == 'runbook:synthetic-phishing-account-verification:v1'
try:
    service.execute_response(case_id, actor)
except ValueError:
    pass
else:
    raise AssertionError('historical approval authorized execution after restore')
case = service.get(case_id)
approved = service.approve_response(case_id, True, actor, 'fresh post-restore approval', case['response'].get('proposal_version', 1))
completed = service.execute_response(case_id, actor)
assert approved['status'] == 'response_approved'
assert completed['response']['execution']['execution_mode'] == 'simulated'
assert completed['response']['execution']['real_enforcement'] is False
print('restore_reapproval_safety=passed')
""",
        ],
        cwd=Path(__file__).parents[2].parent,
        env=restored_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert approval_safety.returncode == 0, approval_safety.stderr
    assert approval_safety.stdout.strip() == "restore_reapproval_safety=passed"


def test_quiescence_gate_blocks_new_work(isolated_mongo):
    client, configured_db = isolated_mongo
    database = "acds_bkp_gate_" + uuid.uuid4().hex
    owner = "acceptance-quiescence-" + uuid.uuid4().hex
    acquire_quiescence(client, database, owner=owner, timeout_seconds=2)
    try:
        from backend.services.phishing_backup_restore import BackupError, assert_writes_allowed

        with pytest.raises(BackupError, match="quiesced"):
            assert_writes_allowed(client[database]["phishing_investigations"])
    finally:
        release_quiescence(client, database, owner=owner)


def test_independent_writer_is_blocked_then_resumes_and_stale_lock_requires_recovery(isolated_mongo, tmp_path):
    client, configured_db = isolated_mongo
    database = "acds_bkp_writer_" + uuid.uuid4().hex
    owner = "acceptance-writer-" + uuid.uuid4().hex
    acquire_quiescence(client, database, owner=owner, timeout_seconds=2)
    child_code = """
from services.phishing_investigation_service import PhishingInvestigationStore
case = {"case_id": "writer-case", "event": {"event_id": "writer-event"}, "status": "detected", "detection": {"severity": "LOW"}}
try:
    PhishingInvestigationStore(persistence_mode="mongo").save_new(case)
except Exception as exc:
    if "quiesced" in str(exc).lower() or exc.__class__.__name__ == "PersistenceUnavailable":
        print("blocked")
        raise SystemExit(0)
    raise
print("resumed")
"""
    env = os.environ.copy()
    env.update({"MONGO_URI": env["ACDS_MONGO_TEST_URI"], "DB_NAME": database, "PYTHONPATH": "backend"})
    try:
        blocked = subprocess.run([sys.executable, "-c", child_code], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
        assert blocked.returncode == 0, blocked.stderr
        assert blocked.stdout.strip() == "blocked"
    finally:
        release_quiescence(client, database, owner=owner)
    resumed = subprocess.run([sys.executable, "-c", child_code], cwd=Path(__file__).parents[2].parent, env=env, capture_output=True, text=True, timeout=30)
    assert resumed.returncode == 0, resumed.stderr
    assert resumed.stdout.strip() == "resumed"
    assert client[database]["phishing_investigations"].count_documents({"case_id": "writer-case"}) == 1

    stale_owner = "crashed-backup-" + uuid.uuid4().hex
    client[database]["phishing_backup_control"].insert_one({"_id": "phishing-workflow", "state": "quiesced", "owner": stale_owner, "acquired_at": "2000-01-01T00:00:00+00:00"})
    with pytest.raises(BackupValidationError, match="explicit"):
        recover_quiescence(client, database, owner=stale_owner)
    recovered = recover_quiescence(client, database, owner=stale_owner, confirm_no_active_work=True)
    assert recovered["recovered"] is True

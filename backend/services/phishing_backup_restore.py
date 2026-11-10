"""Scoped backup and restore for the phishing investigation workflow.

Backups are logical exports, not Mongo snapshots. The caller must quiesce
writes when record/file consistency matters; this module records that limit
in the manifest instead of claiming an atomic live snapshot.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Optional

from bson import json_util
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError

try:
    from config.settings import DB_NAME, MONGO_URI
except ImportError:
    from backend.config.settings import DB_NAME, MONGO_URI

try:
    from services.phishing_investigation_agent import ASSISTANT_VERSION
    from services.phishing_investigation_service import DETECTOR_VERSION, SCHEMA_VERSION
except ImportError:
    from backend.services.phishing_investigation_agent import ASSISTANT_VERSION
    from backend.services.phishing_investigation_service import DETECTOR_VERSION, SCHEMA_VERSION


BACKUP_SCHEMA_VERSION = "1.0"
COLLECTIONS = {
    "investigations": "phishing_investigations",
    "imports": "phishing_investigation_imports",
    "audit": "phishing_investigation_audit",
    "agent_runs": "phishing_investigation_agent_runs",
    "demo_runs": "phishing_demo_runs",
    "knowledge_runbooks": "phishing_knowledge_runbooks",
    "reports": "incident_reports",
    "credential_events": "credential_login_events",
    "credential_alerts": "credential_stuffing_alerts",
    "credential_response_actions": "credential_response_actions",
}
MANIFEST_NAME = "manifest.json"
QUIESCENCE_COLLECTION = "phishing_backup_control"
QUIESCENCE_ID = "phishing-workflow"


class BackupError(RuntimeError):
    pass


class BackupValidationError(BackupError):
    pass


class UnsafeBackupTarget(BackupError):
    pass


def _active_work(database) -> Dict[str, int]:
    """Return work that must drain before the backup lock is acquired."""
    imports = database[COLLECTIONS["imports"]].count_documents({"records": {"$elemMatch": {"state": "processing"}}})
    agent_runs = database[COLLECTIONS["agent_runs"]].count_documents({"active": True})
    demo_runs = database[COLLECTIONS["demo_runs"]].count_documents({"active_slot": {"$exists": True}})
    return {"imports": imports, "agent_runs": agent_runs, "demo_runs": demo_runs}


def assert_writes_allowed(collection) -> None:
    """Reject phishing writes while the CLI-owned quiescence lock is held."""
    control = collection.database[QUIESCENCE_COLLECTION]
    lock = control.find_one({"_id": QUIESCENCE_ID, "state": "quiesced"}, {"owner": 1})
    if lock:
        raise BackupError("Phishing writes are quiesced for a backup")


def acquire_quiescence(client: MongoClient, database_name: str, *, owner: str, timeout_seconds: float = 30.0) -> Dict[str, Any]:
    """Atomically gate new workflow writes after active work has drained."""
    if not owner or timeout_seconds < 0 or timeout_seconds > 300:
        raise BackupValidationError("Invalid quiescence owner or timeout")
    database = client[database_name]
    control = database[QUIESCENCE_COLLECTION]
    deadline = time.monotonic() + timeout_seconds
    while True:
        active = _active_work(database)
        if sum(active.values()) == 0:
            try:
                result = control.update_one(
                    {"_id": QUIESCENCE_ID, "$or": [{"state": {"$exists": False}}, {"state": {"$ne": "quiesced"}}]},
                    {"$set": {"state": "quiesced", "owner": owner, "acquired_at": _utc_now()}},
                    upsert=True,
                )
            except DuplicateKeyError:
                # Another process acquired the single lock document; wait
                # for it to be released or until the bounded timeout.
                result = None
            except Exception as exc:
                raise BackupError("Unable to acquire phishing backup quiescence") from exc
            if result is not None and result.acknowledged:
                final_active = _active_work(database)
                if sum(final_active.values()) == 0:
                    return {"owner": owner, "active_work": final_active, "collection": QUIESCENCE_COLLECTION}
                control.delete_one({"_id": QUIESCENCE_ID, "owner": owner})
        if time.monotonic() >= deadline:
            raise BackupError(f"Active phishing work did not drain: {_active_work(database)}")
        time.sleep(0.1)


def release_quiescence(client: MongoClient, database_name: str, *, owner: str) -> None:
    client[database_name][QUIESCENCE_COLLECTION].delete_one({"_id": QUIESCENCE_ID, "owner": owner})


def recover_quiescence(
    client: MongoClient,
    database_name: str,
    *,
    owner: str,
    confirm_no_active_work: bool = False,
) -> Dict[str, Any]:
    """Explicitly clear a lock left by a crashed backup process.

    Locks are deliberately not auto-expired: silent expiry could reopen writes
    while a slow exporter is still copying files.  Recovery therefore requires
    an operator confirmation and a fresh active-work check, and only removes
    the exact recorded owner.
    """
    if not owner or not confirm_no_active_work:
        raise BackupValidationError("Stale-lock recovery requires explicit no-active-work confirmation")
    database = client[database_name]
    active = _active_work(database)
    if sum(active.values()) != 0:
        raise BackupError(f"Cannot recover quiescence while work is active: {active}")
    result = database[QUIESCENCE_COLLECTION].delete_one(
        {"_id": QUIESCENCE_ID, "state": "quiesced", "owner": owner}
    )
    if result.deleted_count != 1:
        raise BackupError("Quiescence lock was not found for the supplied owner")
    return {"owner": owner, "active_work": active, "recovered": True}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _without_internal_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _without_internal_ids(item) for key, item in value.items() if key != "_id"}
    if isinstance(value, list):
        return [_without_internal_ids(item) for item in value]
    if isinstance(value, tuple):
        return [_without_internal_ids(item) for item in value]
    return value


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json_util.dumps(_without_internal_ids(value), indent=2), encoding="utf-8")


def _read_json(path: Path) -> Any:
    try:
        return json_util.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError) as exc:
        raise BackupValidationError(f"Invalid backup JSON: {path.name}") from exc


def _document_key(document: Dict[str, Any], collection: str) -> Optional[str]:
    keys = {
        COLLECTIONS["investigations"]: "case_id",
        COLLECTIONS["imports"]: "import_id",
        COLLECTIONS["agent_runs"]: "run_id",
        COLLECTIONS["demo_runs"]: "run_id",
        COLLECTIONS["knowledge_runbooks"]: "runbook_id",
        COLLECTIONS["reports"]: "report_id",
        COLLECTIONS["audit"]: "audit_id",
    }
    key = keys.get(collection)
    return str(document.get(key)) if key and document.get(key) is not None else None


def _index_spec(name: str, info: Dict[str, Any]) -> Dict[str, Any]:
    # PyMongo returns the index name as the mapping key; it is not repeated
    # in each index-information value.
    spec = {"name": name, "key": [[str(key), int(direction)] for key, direction in info["key"]]}
    for option in ("unique", "sparse", "expireAfterSeconds", "partialFilterExpression"):
        if option in info:
            spec[option] = _without_internal_ids(info[option])
    return spec


def _safe_relative_filename(value: str) -> str:
    name = Path(value).name
    if not name or name in {".", ".."} or name != value.replace("\\", "/").split("/")[-1]:
        raise BackupValidationError("Report filenames must be simple file names")
    return name


def _configured_target_guard(uri: str, database: str) -> None:
    if not database or database.lower() == "acds" or database.lower() == str(DB_NAME).lower():
        raise UnsafeBackupTarget("Refusing application database or acds target")
    if uri.rstrip("/") == str(MONGO_URI).rstrip("/") and database.lower() == str(DB_NAME).lower():
        raise UnsafeBackupTarget("Refusing configured application database target")


def _require_new_directory(path_value: str, label: str) -> Path:
    path = Path(path_value).resolve()
    if path.exists():
        raise UnsafeBackupTarget(f"{label} must be a new directory: {path}")
    path.mkdir(parents=True, exist_ok=False)
    return path


def _validate_manifest(backup_dir: Path) -> Dict[str, Any]:
    manifest_path = backup_dir / MANIFEST_NAME
    if not manifest_path.is_file():
        raise BackupValidationError("Backup manifest is missing")
    manifest = _read_json(manifest_path)
    if not isinstance(manifest, dict) or manifest.get("backup_schema_version") != BACKUP_SCHEMA_VERSION:
        raise BackupValidationError("Unsupported or invalid backup manifest")
    for artifact in manifest.get("artifacts", []):
        relative = artifact.get("path")
        if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
            raise BackupValidationError("Backup artifact path is unsafe")
        path = (backup_dir / relative).resolve()
        if backup_dir not in path.parents or not path.is_file():
            raise BackupValidationError(f"Backup artifact is missing: {relative}")
        if _sha256(path) != artifact.get("sha256"):
            raise BackupValidationError(f"Backup artifact checksum mismatch: {relative}")
    return manifest


def create_mongo_backup(
    client: MongoClient,
    source_database: str,
    backup_directory: str,
    reports_directory: str,
    *,
    application_version: str = "local-working-tree",
    live_writes_quiesced: bool = False,
    quiescence_owner: Optional[str] = None,
) -> Dict[str, Any]:
    """Export scoped collections and associated report files.

    Each collection and file is read independently. No transaction or
    snapshot read concern is requested, so the manifest explicitly reports a
    non-atomic logical snapshot.
    """
    backup_dir = _require_new_directory(backup_directory, "Backup directory")
    reports_root = Path(reports_directory).resolve()
    if not reports_root.is_dir():
        raise BackupValidationError("Source reports directory does not exist")
    database = client[source_database]
    artifacts = []
    collection_manifest = {}
    report_ids = set()

    for label, collection_name in COLLECTIONS.items():
        documents = [_without_internal_ids(document) for document in database[collection_name].find({})]
        if label == "reports":
            report_ids.update(str(document["report_id"]) for document in documents if document.get("report_id"))
        relative = f"collections/{label}.json"
        path = backup_dir / relative
        _write_json(path, documents)
        artifacts.append({"path": relative, "sha256": _sha256(path), "bytes": path.stat().st_size})
        indexes = [_index_spec(name, info) for name, info in database[collection_name].index_information().items() if name != "_id_"]
        collection_manifest[label] = {"name": collection_name, "count": len(documents), "indexes": indexes}

    metadata_path = reports_root / "reports_metadata.json"
    metadata = _read_json(metadata_path) if metadata_path.is_file() else []
    selected_metadata = [item for item in metadata if str(item.get("report_id")) in report_ids]
    metadata_relative = "reports/reports_metadata.json"
    metadata_backup_path = backup_dir / metadata_relative
    _write_json(metadata_backup_path, selected_metadata)
    artifacts.append({"path": metadata_relative, "sha256": _sha256(metadata_backup_path), "bytes": metadata_backup_path.stat().st_size})

    report_files = []
    for report in database[COLLECTIONS["reports"]].find({}):
        report_id = str(report.get("report_id") or "")
        if not report_id:
            continue
        filename = _safe_relative_filename(str(report.get("filename") or Path(str(report.get("filepath") or "")).name))
        source_path = (reports_root / filename).resolve()
        if not source_path.is_file():
            raise BackupValidationError(f"Associated report file is missing: {filename}")
        relative = f"reports/{filename}"
        destination = backup_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_path, destination)
        checksum = _sha256(destination)
        artifacts.append({"path": relative, "sha256": checksum, "bytes": destination.stat().st_size})
        report_files.append({"report_id": report_id, "filename": filename, "sha256": checksum, "bytes": destination.stat().st_size})

    manifest = {
        "backup_schema_version": BACKUP_SCHEMA_VERSION,
        "application_version": application_version,
        "schema_versions": {"phishing": SCHEMA_VERSION, "detector": DETECTOR_VERSION, "assistant": ASSISTANT_VERSION},
        "created_at": _utc_now(),
        "source_database": source_database,
        "scope": {"collections": COLLECTIONS, "reports_directory": "reports/", "credentials_included": False, "tokens_included": False},
        "consistency": {
            "type": "quiesced_logical_snapshot" if live_writes_quiesced else "non_atomic_logical_snapshot",
            "live_writes_quiesced": bool(live_writes_quiesced),
            "quiescence_owner": quiescence_owner if live_writes_quiesced else None,
            "guarantee": "Workflow writes were gated and active import/assistant work was drained before export; Mongo/filesystem atomic snapshot is not claimed." if live_writes_quiesced else "Records and report files were read independently; quiesce writes for a point-in-time backup.",
        },
        "collections": collection_manifest,
        "report_files": report_files,
        "artifacts": artifacts,
    }
    _write_json(backup_dir / MANIFEST_NAME, manifest)
    return manifest


def _restore_indexes(database, collection_name: str, indexes: Iterable[Dict[str, Any]]) -> None:
    collection = database[collection_name]
    for index in indexes:
        options = {key: value for key, value in index.items() if key not in {"name", "key"}}
        collection.create_index([(key, direction) for key, direction in index["key"]], name=index["name"], **options)


def _prepare_restored_document(label: str, document: Dict[str, Any]) -> Dict[str, Any]:
    """Prevent restored workers/approvals from becoming executable state."""
    restored = copy.deepcopy(document)
    if label == "agent_runs" and restored.get("active"):
        restored.update(
            {
                "active": False,
                "status": "abandoned_after_restore",
                "terminal_reason": "restored_backup_worker_not_resumed",
                "failure_code": "RESTORED_WORKER_NOT_RESUMED",
                "updated_at": _utc_now(),
            }
        )
    if label == "demo_runs" and restored.get("active_slot"):
        restored.pop("active_slot", None)
        restored.update(
            {
                "status": "interrupted",
                "terminal": True,
                "cancel_requested": True,
                "current_stage": "interrupted",
                "required_action": None,
                "failure_code": "RESTORED_WORKER_NOT_RESUMED",
                "failure_detail_safe": "Restored demo workers are not resumed.",
                "finished_at": _utc_now(),
                "updated_at": _utc_now(),
            }
        )
    if label == "investigations" and restored.get("status") == "response_approved":
        response = restored.setdefault("response", {})
        response["restored_requires_reapproval"] = True
        response["previous_approval"] = copy.deepcopy(response.get("approval"))
        response["status"] = "proposed"
        restored["status"] = "response_pending"
        restored["restore_safety"] = "Prior response approval was not carried into executable state"
    return restored


def restore_mongo_backup(
    client: MongoClient,
    backup_directory: str,
    target_database: str,
    report_directory: str,
    *,
    application_uri: Optional[str] = None,
    application_database: Optional[str] = None,
) -> Dict[str, Any]:
    """Restore into a new Mongo database and new report directory only."""
    app_db = application_database or DB_NAME
    # The database name is the enforceable boundary here.  The client is
    # supplied by the caller, so comparing its address to a URI would not
    # reliably identify the application connection and could reject/allow
    # the wrong target.  Callers may still pass the configured names for an
    # explicit second guard.
    if not target_database or target_database.lower() in {"acds", str(app_db).lower()}:
        raise UnsafeBackupTarget("Refusing application database or acds target")
    backup_dir = Path(backup_directory).resolve()
    manifest = _validate_manifest(backup_dir)
    database = client[target_database]
    if database.list_collection_names():
        raise UnsafeBackupTarget("Restore target database must be new and empty")
    # Do not create the report destination until the database safety checks
    # have passed; an unsafe restore must not leave a new output directory.
    report_dir = _require_new_directory(report_directory, "Restore report directory")

    for label, details in manifest["collections"].items():
        collection_name = details["name"]
        documents = _read_json(backup_dir / f"collections/{label}.json")
        if not isinstance(documents, list):
            raise BackupValidationError(f"Collection export is not a list: {label}")
        if documents:
            database[collection_name].insert_many(
                [_without_internal_ids(_prepare_restored_document(label, document)) for document in documents],
                ordered=True,
            )
        _restore_indexes(database, collection_name, details.get("indexes", []))

    report_metadata = _read_json(backup_dir / "reports/reports_metadata.json")
    restored_metadata = []
    for item in report_metadata:
        restored = copy.deepcopy(item)
        filename = _safe_relative_filename(str(restored.get("filename") or ""))
        restored["filepath"] = str(report_dir / filename)
        restored_metadata.append(restored)
    _write_json(report_dir / "reports_metadata.json", restored_metadata)
    for report in manifest.get("report_files", []):
        filename = _safe_relative_filename(report["filename"])
        source = backup_dir / "reports" / filename
        destination = report_dir / filename
        shutil.copy2(source, destination)
        if _sha256(destination) != report["sha256"]:
            raise BackupValidationError(f"Restored report checksum mismatch: {filename}")

    report_collection = database[COLLECTIONS["reports"]]
    for report in report_collection.find({}):
        filename = _safe_relative_filename(str(report.get("filename") or ""))
        report_collection.update_one({"_id": report["_id"]}, {"$set": {"filepath": str(report_dir / filename)}})
    return verify_restored_backup(client, target_database, str(report_dir), manifest)


def verify_restored_backup(client: MongoClient, database_name: str, report_directory: str, manifest: Dict[str, Any]) -> Dict[str, Any]:
    database = client[database_name]
    report_dir = Path(report_directory).resolve()
    checks: Dict[str, Any] = {"database": database_name, "collections": {}, "reports": [], "passed": True}
    for label, details in manifest["collections"].items():
        collection = database[details["name"]]
        count = collection.count_documents({})
        index_names = set(collection.index_information())
        # Mongo does not materialize an empty collection's implicit _id index
        # until a document or explicit index is created. Do not mark an
        # intentionally empty exported collection invalid for that absence;
        # explicit indexes from the manifest remain mandatory.
        expected_indexes = {index["name"] for index in details.get("indexes", [])}
        if count > 0:
            expected_indexes.add("_id_")
        checks["collections"][label] = {"count": count, "expected_count": details["count"], "indexes": sorted(index_names), "indexes_ok": expected_indexes.issubset(index_names)}
        checks["passed"] = checks["passed"] and count == details["count"] and expected_indexes.issubset(index_names)
    for report in manifest.get("report_files", []):
        path = report_dir / _safe_relative_filename(report["filename"])
        checksum = _sha256(path) if path.is_file() else None
        item = {"report_id": report["report_id"], "path": str(path), "checksum": checksum, "checksum_ok": checksum == report["sha256"]}
        checks["reports"].append(item)
        checks["passed"] = checks["passed"] and item["checksum_ok"]
    return checks

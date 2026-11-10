"""Customer-useful phishing investigation persistence and safe response workflow.

This service deliberately reuses the existing ``agents.OrchestratorAgent``
for detection and evidence.  It adds the case/event/audit boundary around that
pipeline; it is not a second detector or orchestration framework.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import threading
import uuid
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from database.connection import get_collection
    from agents.orchestrator_agent import get_orchestrator_agent
except ImportError:
    from backend.database.connection import get_collection
    from backend.agents.orchestrator_agent import get_orchestrator_agent

try:
    from pymongo import ReturnDocument
    from pymongo.errors import DuplicateKeyError
except ImportError:  # pragma: no cover - dependency is declared by the backend
    DuplicateKeyError = type("DuplicateKeyError", (Exception,), {})


SCHEMA_VERSION = "1.0"
DETECTOR_VERSION = "2.0.0"
MAX_CONTENT_LENGTH = 100_000
MAX_IMPORT_BYTES = 2 * 1024 * 1024
MAX_IMPORT_RECORDS = 100
IMPORT_LEASE_SECONDS = 5
IMPORT_COLLECTION = "phishing_investigation_imports"
COLLECTION = "phishing_investigations"
AUDIT_COLLECTION = "phishing_investigation_audit"
DEFAULT_PATH = Path(os.getenv("PHISHING_INVESTIGATIONS_PATH", "data/phishing_investigations.json"))
DEFAULT_PERSISTENCE_MODE = os.getenv("PHISHING_INVESTIGATION_PERSISTENCE_MODE", "mongo").strip().lower()

ALLOWED_DECISIONS = {"true_positive", "false_positive", "needs_review"}
CASE_TRANSITIONS = {
    "detected": {"under_review", "response_pending", "closed"},
    "under_review": {"response_pending", "closed"},
    "response_pending": {"response_approved", "response_rejected"},
    "response_approved": {"response_completed", "response_failed"},
    "response_rejected": {"closed"},
    "response_completed": {"closed"},
    "response_failed": {"closed"},
    "detection_failed": {"closed"},
    "closed": set(),
}

QUEUE_SORT_FIELDS = {
    "updated_at": "updated_at",
    "created_at": "created_at",
    "case_id": "case_id",
    "severity": "detection.severity",
}
QUEUE_STATUSES = set(CASE_TRANSITIONS) | {"response_rejected"}
QUEUE_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def actor_record(actor: Dict[str, Any]) -> Dict[str, str]:
    """Return only non-sensitive actor identity fields from a JWT user."""
    return {
        "user_id": str(actor.get("id") or actor.get("user_id") or "unknown"),
        "email": str(actor.get("email") or "unknown"),
        "role": str(actor.get("role") or "user"),
    }


def json_safe(value: Any) -> Any:
    """Serialize BSON/datetime values without changing stored identifiers."""
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items() if k != "_id"}
    if isinstance(value, list):
        return [json_safe(item) for item in value]
    if isinstance(value, tuple):
        return [json_safe(item) for item in value]
    if isinstance(value, datetime):
        # PyMongo returns naive UTC by default, not machine-local time.
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if value.__class__.__name__ == "ObjectId":
        return str(value)
    return value


def _event_id(payload: Dict[str, Any]) -> str:
    material = "|".join(
        str(payload.get(key) or "")
        for key in ("source", "email_id", "sender", "recipient", "subject", "content")
    )
    return f"evt_{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24]}"


def _proposal_hash(actions: Any) -> str:
    material = json.dumps(actions or [], sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class PhishingInvestigationStore:
    """Repository with explicit durable Mongo or explicitly selected local mode."""

    _lock = threading.RLock()

    def __init__(self, path: Optional[str] = None, persistence_mode: Optional[str] = None):
        self.path = Path(path or DEFAULT_PATH)
        self.mode = (persistence_mode or DEFAULT_PERSISTENCE_MODE).strip().lower()
        if self.mode not in {"mongo", "local"}:
            raise ValueError("PHISHING_INVESTIGATION_PERSISTENCE_MODE must be 'mongo' or 'local'")
        if self.mode == "local":
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._ensure_file()

    @property
    def is_durable(self) -> bool:
        return self.mode == "mongo"

    def persistence_status(self) -> Dict[str, Any]:
        collection_available = self._collection(COLLECTION) is not None if self.is_durable else True
        return {
            "mode": self.mode,
            "durable": self.is_durable and collection_available,
            "available": collection_available,
        }

    def _require_collection(self, name: str):
        collection = self._collection(name)
        if collection is None:
            raise PersistenceUnavailable("Durable phishing investigation store is unavailable")
        return collection

    @staticmethod
    def _assert_writes_allowed(collection) -> None:
        try:
            from services.phishing_backup_restore import assert_writes_allowed
        except ImportError:
            from backend.services.phishing_backup_restore import assert_writes_allowed
        assert_writes_allowed(collection)

    def _ensure_file(self) -> None:
        if not self.path.exists():
            self.path.write_text(json.dumps({"schema_version": SCHEMA_VERSION, "cases": []}, indent=2), encoding="utf-8")

    def _read_local(self) -> Dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"schema_version": SCHEMA_VERSION, "cases": []}

    def _write_local(self, data: Dict[str, Any]) -> None:
        temporary = self.path.with_suffix(self.path.suffix + ".tmp")
        temporary.write_text(json.dumps(json_safe(data), indent=2), encoding="utf-8")
        temporary.replace(self.path)

    def _collection(self, name: str):
        try:
            return get_collection(name) if get_collection else None
        except Exception:
            return None

    def find_by_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            collection = self._require_collection(COLLECTION)
            found = collection.find_one({"event.event_id": event_id})
            return json_safe(found) if found else None
        with self._lock:
            return next((copy.deepcopy(item) for item in self._read_local().get("cases", []) if item.get("event", {}).get("event_id") == event_id), None)

    def find_by_episode(self, episode_id: str) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            collection = self._require_collection(COLLECTION)
            found = collection.find_one({"case_type": "credential_stuffing", "episode_id": episode_id})
            return json_safe(found) if found else None
        with self._lock:
            return next((copy.deepcopy(item) for item in self._read_local().get("cases", []) if item.get("case_type") == "credential_stuffing" and item.get("episode_id") == episode_id), None)

    def find_import(self, import_id: str) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            collection = self._require_collection(IMPORT_COLLECTION)
            found = collection.find_one({"import_id": import_id})
            return json_safe(found) if found else None
        with self._lock:
            return next((copy.deepcopy(item) for item in self._read_local().get("imports", []) if item.get("import_id") == import_id), None)

    def save_import(self, import_document: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if self.is_durable:
                collection = self._require_collection(IMPORT_COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    collection.create_index("import_id", unique=True)
                    collection.insert_one(copy.deepcopy(import_document))
                except DuplicateKeyError:
                    existing = self.find_import(import_document["import_id"])
                    if existing:
                        return existing
                    raise PersistenceUnavailable("Durable phishing import reservation was lost")
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing import write failed") from exc
            else:
                data = self._read_local()
                existing = next((item for item in data.setdefault("imports", []) if item.get("import_id") == import_document["import_id"]), None)
                if existing:
                    return copy.deepcopy(existing)
                data["imports"].append(copy.deepcopy(import_document))
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing import write failed") from exc
            return copy.deepcopy(import_document)

    def update_import(self, import_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if self.is_durable:
                collection = self._require_collection(IMPORT_COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    result = collection.update_one({"import_id": import_id}, {"$set": copy.deepcopy(updates)})
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing import update failed") from exc
                if result.matched_count != 1:
                    raise PersistenceUnavailable("Durable phishing import record disappeared")
            else:
                data = self._read_local()
                target = next((item for item in data.setdefault("imports", []) if item.get("import_id") == import_id), None)
                if target is None:
                    raise PersistenceUnavailable("Local phishing import record disappeared")
                target.update(copy.deepcopy(updates))
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing import update failed") from exc
            result = self.find_import(import_id)
            if result is None:
                raise PersistenceUnavailable("Phishing import reload failed")
            return result

    def claim_import_record(self, import_id: str, source_record_id: str, lease_id: str) -> Optional[Dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=IMPORT_LEASE_SECONDS)).isoformat()
        if self.is_durable:
            collection = self._require_collection(IMPORT_COLLECTION)
            self._assert_writes_allowed(collection)
            try:
                document = collection.find_one_and_update(
                    {"import_id": import_id, "records": {"$elemMatch": {"source_record_id": source_record_id, "$or": [{"state": {"$in": ["pending", "retryable"]}}, {"state": "processing", "lease_at": {"$lt": cutoff}}]}}},
                    {"$set": {"records.$.state": "processing", "records.$.lease_id": lease_id, "records.$.lease_at": datetime.now(timezone.utc).isoformat(), "updated_at": utc_now()}},
                    return_document=ReturnDocument.AFTER,
                )
            except Exception as exc:
                raise PersistenceUnavailable("Durable phishing import claim failed") from exc
            if not document:
                return None
            return next((copy.deepcopy(item) for item in document.get("records", []) if item.get("source_record_id") == source_record_id and item.get("lease_id") == lease_id), None)
        with self._lock:
            data = self._read_local()
            target_import = next((item for item in data.setdefault("imports", []) if item.get("import_id") == import_id), None)
            if not target_import:
                return None
            now = datetime.now(timezone.utc)
            for item in target_import.get("records", []):
                lease_at = self._as_datetime(item.get("lease_at"))
                reclaimable = item.get("state") in {"pending", "retryable"} or (item.get("state") == "processing" and lease_at and (now - lease_at).total_seconds() >= IMPORT_LEASE_SECONDS)
                if item.get("source_record_id") == source_record_id and reclaimable:
                    item.update({"state": "processing", "lease_id": lease_id, "lease_at": now.isoformat()})
                    target_import["updated_at"] = now.isoformat()
                    self._write_local(data)
                    return copy.deepcopy(item)
            return None

    def update_import_record(self, import_id: str, source_record_id: str, lease_id: str, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        updates = {f"records.$.{key}": copy.deepcopy(value) for key, value in result.items()}
        updates["records.$.lease_id"] = None
        updates["records.$.lease_at"] = None
        updates["updated_at"] = utc_now()
        if self.is_durable:
            collection = self._require_collection(IMPORT_COLLECTION)
            self._assert_writes_allowed(collection)
            try:
                matched = collection.update_one({"import_id": import_id, "records": {"$elemMatch": {"source_record_id": source_record_id, "lease_id": lease_id}}}, {"$set": updates})
            except Exception as exc:
                raise PersistenceUnavailable("Durable phishing import result update failed") from exc
            if matched.matched_count != 1:
                raise StateConflict("Import record lease changed before its result was saved")
        else:
            with self._lock:
                data = self._read_local()
                target_import = next((item for item in data.setdefault("imports", []) if item.get("import_id") == import_id), None)
                target = next((item for item in (target_import or {}).get("records", []) if item.get("source_record_id") == source_record_id and item.get("lease_id") == lease_id), None)
                if not target:
                    raise StateConflict("Import record lease changed before its result was saved")
                target.update(copy.deepcopy(result)); target["lease_id"] = None; target["lease_at"] = None; target_import["updated_at"] = utc_now()
                self._write_local(data)
        return self.find_import(import_id)

    def mark_import_retryable(self, import_id: str) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc)
        cutoff = (now - timedelta(seconds=IMPORT_LEASE_SECONDS)).isoformat()
        if self.is_durable:
            collection = self._require_collection(IMPORT_COLLECTION)
            self._assert_writes_allowed(collection)
            try:
                collection.update_one({"import_id": import_id}, {"$set": {"records.$[failed].state": "retryable", "updated_at": now.isoformat()}}, array_filters=[{"failed.state": "failed"}])
                collection.update_one({"import_id": import_id}, {"$set": {"records.$[stale].state": "retryable", "updated_at": now.isoformat()}}, array_filters=[{"stale.state": "processing", "stale.lease_at": {"$lt": cutoff}}])
            except Exception as exc:
                raise PersistenceUnavailable("Durable phishing import recovery claim failed") from exc
        else:
            with self._lock:
                data = self._read_local(); target = next((item for item in data.setdefault("imports", []) if item.get("import_id") == import_id), None)
                if target:
                    for item in target.get("records", []):
                        lease_at = self._as_datetime(item.get("lease_at"))
                        if item.get("state") == "failed" or (item.get("state") == "processing" and lease_at and (now - lease_at).total_seconds() >= IMPORT_LEASE_SECONDS): item["state"] = "retryable"
                    target["updated_at"] = now.isoformat(); self._write_local(data)
        return self.find_import(import_id)
    def get(self, case_id: str) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            collection = self._require_collection(COLLECTION)
            found = collection.find_one({"case_id": case_id})
            return json_safe(found) if found else None
        with self._lock:
            return next((copy.deepcopy(item) for item in self._read_local().get("cases", []) if item.get("case_id") == case_id), None)

    @staticmethod
    def _queue_item(case: Dict[str, Any]) -> Dict[str, Any]:
        detection = case.get("detection") or {}
        event = case.get("event") or {}
        subject = str(event.get("subject") or "No subject")
        return json_safe({
            "case_id": case.get("case_id"),
            "subject": subject[:160],
            "severity": detection.get("severity") or "UNKNOWN",
            "status": case.get("status"),
            "owner": case.get("owner"),
            "assignment_version": int(case.get("assignment_version", 0)),
            "created_at": case.get("created_at"),
            "updated_at": case.get("updated_at"),
            "case_type": case.get("case_type", "phishing"),
        })

    @staticmethod
    def _as_datetime(value: Any) -> Optional[datetime]:
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if isinstance(value, str):
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                return None
        return None

    def list_cases(
        self,
        *,
        page: int,
        page_size: int,
        statuses: Optional[set[str]] = None,
        severity: Optional[str] = None,
        assigned_to: Optional[str] = None,
        unassigned: bool = False,
        mine: Optional[Dict[str, Any]] = None,
        created_from: Optional[datetime] = None,
        created_to: Optional[datetime] = None,
        sort_by: str = "updated_at",
        sort_order: str = "desc",
        include_demo: bool = False,
    ) -> Dict[str, Any]:
        sort_field = QUEUE_SORT_FIELDS[sort_by]
        if self.is_durable:
            collection = self._require_collection(COLLECTION)
            query: Dict[str, Any] = {}
            if not include_demo:
                query["data_scope"] = {"$ne": "demo"}
            if statuses:
                query["status"] = {"$in": sorted(statuses)}
            if severity:
                query["detection.severity"] = severity
            if assigned_to:
                query["$or"] = [{"owner.user_id": assigned_to}, {"owner.email": assigned_to}]
            elif unassigned:
                query["$or"] = [{"owner": None}, {"owner.user_id": {"$exists": False}}]
            if mine:
                query["$or"] = [{"owner.user_id": str(mine.get("id"))}, {"owner.email": mine.get("email")}]
            if created_from or created_to:
                query["created_at"] = {}
                if created_from:
                    query["created_at"]["$gte"] = created_from.astimezone(timezone.utc).isoformat()
                if created_to:
                    query["created_at"]["$lte"] = created_to.astimezone(timezone.utc).isoformat()
            projection = {
                "_id": 0,
                "case_id": 1,
                "status": 1,
                "owner": 1,
                "assignment_version": 1,
                "created_at": 1,
                "updated_at": 1,
                "event.subject": 1,
                "detection.severity": 1,
            }
            direction = -1 if sort_order == "desc" else 1
            cursor = collection.find(query, projection).sort([(sort_field, direction), ("case_id", direction)])
            total = collection.count_documents(query)
            items = [self._queue_item(item) for item in cursor.skip((page - 1) * page_size).limit(page_size)]
            return {"items": items, "total": total}

        with self._lock:
            cases = self._read_local().get("cases", [])
            filtered = []
            mine_ids = {str(mine.get("id")), str(mine.get("email"))} if mine else set()
            for case in cases:
                if not include_demo and case.get("data_scope") == "demo":
                    continue
                detection = case.get("detection") or {}
                owner = case.get("owner") or {}
                if statuses and case.get("status") not in statuses:
                    continue
                if severity and str(detection.get("severity") or "UNKNOWN").upper() != severity:
                    continue
                owner_values = {str(owner.get("user_id")), str(owner.get("email"))}
                if assigned_to and assigned_to not in owner_values:
                    continue
                if unassigned and case.get("owner"):
                    continue
                if mine and not mine_ids.intersection(owner_values):
                    continue
                created_at = self._as_datetime(case.get("created_at"))
                if created_from and (created_at is None or created_at < created_from):
                    continue
                if created_to and (created_at is None or created_at > created_to):
                    continue
                filtered.append(case)

            def sort_value(item: Dict[str, Any]):
                if sort_by == "severity":
                    return {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(
                        str((item.get("detection") or {}).get("severity") or "UNKNOWN").upper(), 0
                    )
                return item.get(sort_by) or ""

            reverse = sort_order == "desc"
            filtered.sort(key=lambda item: (sort_value(item), item.get("case_id") or ""), reverse=reverse)
            start = (page - 1) * page_size
            return {"items": [self._queue_item(item) for item in filtered[start:start + page_size]], "total": len(filtered)}

    @staticmethod
    def _same_event(existing: Dict[str, Any], incoming: Dict[str, Any]) -> bool:
        existing_event = existing.get("event", {})
        # Provenance includes the submitting actor, which must not make a
        # retry of the same event key conflict.  Identity is recorded on the
        # case/audit trail; payload equivalence is based on the event fields.
        comparable = ("event_kind", "event_id", "event_time", "source", "source_namespace", "source_record_id", "email_id", "sender", "recipient", "subject", "content", "host_id", "process_id", "process_name", "user", "command", "behavior", "observed_evidence", "account", "source_ip", "login_outcome", "sample_id", "filename", "file_hash", "file_size", "file_type", "metadata", "analysis_type", "data_scope")
        return all(existing_event.get(key) == incoming.get(key) for key in comparable)

    def save_new(self, case: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            if case.get("case_type") == "credential_stuffing" and case.get("episode_id"):
                existing_episode = self.find_by_episode(case["episode_id"])
                if existing_episode:
                    return existing_episode
            existing = self.find_by_event(case["event"]["event_id"])
            if existing:
                if not self._same_event(existing, case["event"]):
                    raise EventConflict("event_id is already associated with a different payload")
                return existing
            if self.is_durable:
                collection = self._require_collection(COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    # Match the names owned by migration v012. Recreating an
                    # equivalent index under Mongo's generated name raises
                    # IndexOptionsConflict on a fresh installed database.
                    collection.create_index("case_id", unique=True, name="investigation_case_id")
                    collection.create_index("event.event_id", unique=True, name="investigation_event_id")
                    collection.create_index("episode_id", unique=True, name="investigation_credential_episode_id", partialFilterExpression={"case_type": "credential_stuffing"})
                    collection.insert_one(copy.deepcopy(case))
                except DuplicateKeyError:
                    if case.get("case_type") == "credential_stuffing" and case.get("episode_id"):
                        existing_episode = self.find_by_episode(case["episode_id"])
                        if existing_episode:
                            return existing_episode
                    existing = self.find_by_event(case["event"]["event_id"])
                    if existing and self._same_event(existing, case["event"]):
                        return existing
                    raise EventConflict("event_id is already associated with a different payload")
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing investigation write failed") from exc
            else:
                data = self._read_local()
                data.setdefault("cases", []).append(copy.deepcopy(case))
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing investigation write failed") from exc
            return copy.deepcopy(case)

    def update_transition(self, case_id: str, expected_status: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self.is_durable:
                collection = self._require_collection(COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    result = collection.update_one(
                        {"case_id": case_id, "status": expected_status},
                        {"$set": copy.deepcopy(updates)},
                    )
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing investigation update failed") from exc
                if result.matched_count != 1:
                    current = collection.find_one({"case_id": case_id})
                    if current is None:
                        return None
                    raise StateConflict(f"Case changed from expected state {expected_status}")
            else:
                data = self._read_local()
                target = next((item for item in data.get("cases", []) if item.get("case_id") == case_id), None)
                if target is None:
                    return None
                if target.get("status") != expected_status:
                    raise StateConflict(f"Case changed from expected state {expected_status}")
                target.update(copy.deepcopy(updates))
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing investigation update failed") from exc
            return self.get(case_id)

    def update_assignment(self, case_id: str, expected_version: int, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self.is_durable:
                collection = self._require_collection(COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    version_filter: Dict[str, Any] = {"case_id": case_id, "assignment_version": expected_version}
                    if expected_version == 0:
                        version_filter = {"case_id": case_id, "$or": [{"assignment_version": 0}, {"assignment_version": {"$exists": False}}]}
                    result = collection.update_one(
                        version_filter,
                        {"$set": copy.deepcopy(updates), "$inc": {"assignment_version": 1}},
                    )
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing assignment update failed") from exc
                if result.matched_count != 1:
                    current = collection.find_one({"case_id": case_id})
                    if current is None:
                        return None
                    raise StateConflict("Case assignment changed since it was loaded")
            else:
                data = self._read_local()
                target = next((item for item in data.get("cases", []) if item.get("case_id") == case_id), None)
                if target is None:
                    return None
                if int(target.get("assignment_version", 0)) != expected_version:
                    raise StateConflict("Case assignment changed since it was loaded")
                target.update(copy.deepcopy(updates))
                target["assignment_version"] = expected_version + 1
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing assignment update failed") from exc
            return self.get(case_id)

    def update_report(self, case_id: str, report: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Persist report state without changing the case/response state."""
        with self._lock:
            # Report lifecycle writes are metadata changes, not case changes.
            # Keep the case timestamp stable so report.case_version remains
            # comparable across repeated generation requests.
            updates = {"report": copy.deepcopy(report), "report_id": report.get("report_id")}
            if self.is_durable:
                collection = self._require_collection(COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    result = collection.update_one({"case_id": case_id}, {"$set": updates})
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing report association update failed") from exc
                if result.matched_count != 1:
                    return None
            else:
                data = self._read_local()
                target = next((item for item in data.get("cases", []) if item.get("case_id") == case_id), None)
                if target is None:
                    return None
                target.update(copy.deepcopy(updates))
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local phishing report association update failed") from exc
            return self.get(case_id)

    def update_credential_episode_summary(self, case_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Update only the derived credential episode snapshot.

        Response/approval fields are intentionally excluded from this update so
        late event reconciliation cannot alter an approved proposal or action.
        """
        allowed = {"event", "detection", "evidence", "audit_events", "updated_at"}
        safe_updates = {key: copy.deepcopy(value) for key, value in updates.items() if key in allowed}
        with self._lock:
            if self.is_durable:
                collection = self._require_collection(COLLECTION)
                self._assert_writes_allowed(collection)
                try:
                    result = collection.update_one(
                        {"case_id": case_id, "case_type": "credential_stuffing"},
                        {"$set": safe_updates},
                    )
                except Exception as exc:
                    raise PersistenceUnavailable("Durable credential episode summary update failed") from exc
                if result.matched_count != 1:
                    return None
            else:
                data = self._read_local()
                target = next((item for item in data.get("cases", []) if item.get("case_id") == case_id and item.get("case_type") == "credential_stuffing"), None)
                if target is None:
                    return None
                target.update(safe_updates)
                try:
                    self._write_local(data)
                except Exception as exc:
                    raise PersistenceUnavailable("Local credential episode summary update failed") from exc
            return self.get(case_id)


_store: Optional[PhishingInvestigationStore] = None


def get_phishing_investigation_store() -> PhishingInvestigationStore:
    global _store
    if _store is None:
        _store = PhishingInvestigationStore()
    return _store


class PersistenceUnavailable(RuntimeError):
    pass


class EventConflict(RuntimeError):
    pass


class StateConflict(RuntimeError):
    pass


class PhishingInvestigationService:
    def __init__(self, store: Optional[PhishingInvestigationStore] = None, orchestrator_factory=None):
        self.store = store or get_phishing_investigation_store()
        self.orchestrator_factory = orchestrator_factory or get_orchestrator_agent

    def _audit(self, case: Dict[str, Any], event_type: str, actor: Dict[str, Any], outcome: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        entry = {
            "audit_id": f"audit_{uuid.uuid4().hex}",
            "event_type": event_type,
            "case_id": case["case_id"],
            "event_id": case["event"]["event_id"],
            "correlation_id": case["correlation_id"],
            "actor": actor_record(actor),
            "timestamp": utc_now(),
            "outcome": outcome,
            "details": details or {},
        }
        case.setdefault("audit_events", []).append(entry)
        return entry

    def submit(self, payload: Dict[str, Any], actor: Dict[str, Any]) -> Dict[str, Any]:
        if not payload.get("content") or len(payload["content"]) > MAX_CONTENT_LENGTH:
            raise ValueError(f"content is required and must be at most {MAX_CONTENT_LENGTH} characters")
        # Keep event time distinct from ingestion time.  When a source does
        # not provide event time it remains null so retries have identical
        # idempotency material; ingested_at records receipt time.
        event_time = payload.get("event_time")
        event = {
            "schema_version": SCHEMA_VERSION,
            "event_id": payload.get("event_id") or _event_id({**payload, "event_time": event_time}),
            "event_time": event_time,
            "ingested_at": utc_now(),
            "source": payload.get("source") or "analyst_api",
            "provenance": payload.get("provenance") or {"kind": "analyst_submission", "actor_id": actor_record(actor)["user_id"]},
            "email_id": payload.get("email_id"),
            "sender": payload.get("sender"),
            "recipient": payload.get("recipient"),
            "subject": payload.get("subject"),
            "content": payload["content"],
            "source_namespace": payload.get("source_namespace"),
            "source_record_id": payload.get("source_record_id"),
            "source_event_id": payload.get("source_event_id") or payload.get("event_id"),
            "data_scope": payload.get("data_scope") or "operator",
        }
        with self.store._lock:
            existing = self.store.find_by_event(event["event_id"])
            if existing:
                if not self.store._same_event(existing, event):
                    raise EventConflict("event_id is already associated with a different payload")
                return existing

            case = {
                "schema_version": SCHEMA_VERSION,
                "case_id": f"case_{uuid.uuid4().hex}",
                "correlation_id": f"corr_{uuid.uuid4().hex}",
                "data_scope": event["data_scope"],
                "event": event,
                "owner": actor_record(actor),
                "assignment_version": 0,
                "status": "detected",
                "analyst_notes": [],
                "decision_history": [],
                "response": {"status": "not_proposed", "execution": None, "history": []},
                "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None},
                "report_id": None,
                "created_at": utc_now(),
                "updated_at": utc_now(),
                "audit_events": [],
            }
            self._audit(case, "submission_received", actor, "accepted", {"source": event["source"]})
            try:
                orchestrator = self.orchestrator_factory()
                # Keep the investigation slice on detection/evidence only;
                # response remains behind its separate case approval gate.
                result = orchestrator.process_email(
                    event["content"],
                    event.get("email_id") or event["event_id"],
                    include_response=False,
                )
                detection = (result.get("pipeline_results") or {}).get("detection") or {}
                explanation = (result.get("pipeline_results") or {}).get("explainability") or {}
                if detection.get("status") in {"error", "failed"} or not isinstance(detection.get("is_phishing"), bool):
                    raise RuntimeError(detection.get("error") or "Detection did not produce a valid assessment")
                case["detection"] = {
                    "is_phishing": detection["is_phishing"],
                    "confidence": detection.get("confidence"),
                    "risk_score": detection.get("risk_score"),
                    "severity": detection.get("severity"),
                    "mode": "ml_model" if detection.get("model_used") else "heuristic",
                    "detector_version": getattr(orchestrator.detection_agent, "VERSION", DETECTOR_VERSION),
                    "status": "completed",
                }
                case["evidence"] = {
                    "explanation": explanation.get("explanation"),
                    "iocs": explanation.get("iocs", {}),
                    "keywords": explanation.get("keyword_analysis", {}),
                    "items": explanation.get("evidence", []),
                }
                case["pipeline_trace"] = json_safe(result.get("lifecycle_trace", {}))
                case["report_id"] = result.get("report_id")
                self._audit(case, "detection_completed", actor, "phishing" if detection["is_phishing"] else "safe", {"mode": case["detection"]["mode"], "detector_version": case["detection"]["detector_version"]})
            except Exception as exc:
                case["status"] = "detection_failed"
                case["detection"] = {"status": "failed", "error": str(exc), "mode": "not_assessed", "detector_version": DETECTOR_VERSION}
                case["evidence"] = {"items": [], "status": "unavailable"}
                self._audit(case, "detection_failed", actor, "failed", {"error_type": exc.__class__.__name__})
            case["updated_at"] = utc_now()
            return self.store.save_new(case)

    @staticmethod
    def _credential_episode_id(source_namespace: str, source_ip: str, event_time: Any) -> str:
        parsed = PhishingInvestigationStore._as_datetime(event_time) or datetime.now(timezone.utc)
        bucket = int(parsed.timestamp()) // (5 * 60)
        material = f"credential-stuffing|{source_namespace}|{source_ip}|{bucket}"
        return f"cred_episode_{hashlib.sha256(material.encode('utf-8')).hexdigest()[:24]}"

    def _reconcile_credential_episode(
        self,
        case: Dict[str, Any],
        actor: Dict[str, Any],
        additional_events: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Refresh a credential case from the complete durable episode.

        The episode summary is defined by all persisted events in its five
        minute episode. The representative event is the greatest event time,
        then the greatest event ID, so arrival order cannot select the case
        snapshot. Only event/detection/evidence/audit fields are updated;
        response proposal and execution fields are deliberately untouched.
        """
        try:
            from services.credential_stuffing_service import get_credential_stuffing_service, LOGIN_EVENTS_COLLECTION
        except ImportError:
            from backend.services.credential_stuffing_service import get_credential_stuffing_service, LOGIN_EVENTS_COLLECTION

        detector = get_credential_stuffing_service()
        source_event = case.get("event") or {}
        namespace = str(source_event.get("source_namespace") or source_event.get("source") or "credential_api")
        source_ip = str(source_event.get("source_ip") or "unknown")
        collection = detector._collection(LOGIN_EVENTS_COLLECTION)
        candidates = []
        for item in collection.find({"source_namespace": namespace, "ip_address": source_ip}):
            item_time = item.get("event_time") or item.get("timestamp")
            if self._credential_episode_id(namespace, source_ip, item_time) == case.get("episode_id"):
                candidates.append(item)
        known_ids = {str(item.get("event_id")) for item in candidates}
        for item in additional_events or []:
            normalized = detector._normalize_event(item)
            if (
                str(normalized.get("event_id")) not in known_ids
                and normalized.get("source_namespace") == namespace
                and normalized.get("ip_address") == source_ip
                and self._credential_episode_id(namespace, source_ip, normalized.get("event_time")) == case.get("episode_id")
            ):
                candidates.append(normalized)
                known_ids.add(str(normalized.get("event_id")))
        if not candidates:
            return case

        candidates.sort(key=lambda item: (
            PhishingInvestigationStore._as_datetime(item.get("event_time") or item.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc),
            str(item.get("event_id") or ""),
        ))
        representative = candidates[-1]
        detection_result = detector._detect(representative, additional_events=candidates)
        if detection_result.get("risk_score", 0) < 0.40:
            return case

        event = {
            "schema_version": representative.get("schema_version", SCHEMA_VERSION),
            "event_kind": "credential_login",
            "event_id": representative.get("event_id"),
            "event_time": representative.get("event_time") or representative.get("timestamp"),
            "ingested_at": representative.get("ingested_at"),
            "source": representative.get("source") or source_event.get("source"),
            "source_namespace": namespace,
            "source_record_id": representative.get("source_record_id"),
            "source_event_id": representative.get("source_event_id") or representative.get("event_id"),
            "provenance": representative.get("provenance") or source_event.get("provenance") or {},
            "account": representative.get("account") or representative.get("username"),
            "source_ip": source_ip,
            "login_outcome": representative.get("login_outcome") or ("success" if representative.get("success") else "failure"),
        }
        detection = {
            "is_credential_stuffing": True,
            "confidence": detection_result.get("confidence"),
            "risk_score": detection_result.get("risk_score"),
            "severity": detection_result.get("severity"),
            "mode": detection_result.get("detection_source", "rule_based"),
            "detector_version": "credential-rules-1.0",
            "status": "completed",
        }
        event_times = [PhishingInvestigationStore._as_datetime(item.get("event_time") or item.get("timestamp")) for item in candidates]
        parsed_times = [item for item in event_times if item is not None]
        evidence = {
            "items": detection_result.get("evidence", []),
            "observed_facts": detection_result.get("features", {}),
            "window_minutes": 5,
            "event_time": event.get("event_time"),
            "event_ids": sorted(str(item.get("event_id")) for item in candidates),
            "event_count": len(candidates),
            "window_start": min(parsed_times).isoformat() if parsed_times else None,
            "window_end": max(parsed_times).isoformat() if parsed_times else None,
            "summary_basis": "reconciled_episode",
            "representative_event_id": event.get("event_id"),
            "limitations": ["Failed-login patterns indicate suspicious activity; they do not confirm account compromise."],
        }
        changed = (
            case.get("event") != event
            or case.get("detection") != detection
            or case.get("evidence") != evidence
        )
        if not changed:
            return case
        refreshed = copy.deepcopy(case)
        refreshed["event"] = event
        refreshed["detection"] = detection
        refreshed["evidence"] = evidence
        self._audit(
            refreshed,
            "credential_episode_reconciled",
            actor,
            "updated",
            {
                "summary_basis": "reconciled_episode",
                "representative_event_id": event.get("event_id"),
                "event_count": len(candidates),
                "proposal_preserved": True,
            },
        )
        refreshed["updated_at"] = utc_now()
        updated = self.store.update_credential_episode_summary(case["case_id"], {
            "event": refreshed["event"],
            "detection": refreshed["detection"],
            "evidence": refreshed["evidence"],
            "audit_events": refreshed.get("audit_events", []),
            "updated_at": refreshed["updated_at"],
        })
        return updated or case

    def submit_credential(self, payload: Dict[str, Any], actor: Dict[str, Any], additional_events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Persist one credential detection episode using the shared case foundation."""
        forbidden = {"password", "password_hash", "token", "access_token", "refresh_token", "secret"}
        if forbidden.intersection(payload):
            raise ValueError("Login events must not contain passwords, tokens, or authentication secrets")
        event_time = payload.get("event_time")
        source_namespace = str(payload.get("source_namespace") or payload.get("source") or "credential_api")
        source_ip = str(payload.get("source_ip") or "unknown").strip()
        event = {
            "schema_version": payload.get("schema_version", "1.0"),
            "event_kind": "credential_login",
            "event_id": payload.get("event_id"),
            "event_time": event_time,
            "ingested_at": utc_now(),
            "source": payload.get("source") or "credential_api",
            "source_namespace": source_namespace,
            "source_record_id": payload.get("source_record_id"),
            "source_event_id": payload.get("source_event_id") or payload.get("event_id"),
            "provenance": payload.get("provenance") or {},
            "account": str(payload.get("account") or "").strip().lower(),
            "source_ip": source_ip,
            "login_outcome": str(payload.get("login_outcome") or "failure").lower(),
        }
        if not event["account"] or not event["source_ip"] or not event["event_id"] or not event["event_time"]:
            raise ValueError("event_id, event_time, account, and source_ip are required")
        episode_id = payload.get("episode_id") or self._credential_episode_id(source_namespace, source_ip, event_time)
        try:
            from services.credential_stuffing_service import get_credential_stuffing_service
        except ImportError:
            from backend.services.credential_stuffing_service import get_credential_stuffing_service
        detection_result = get_credential_stuffing_service().process_login_event(event, additional_events=additional_events)
        if detection_result.get("risk_score", 0) < 0.40:
            return {"event_id": event["event_id"], "case": None, "case_id": None, "detection": detection_result, "episode_id": episode_id}
        existing = self.store.find_by_episode(episode_id)
        if existing:
            refreshed = self._reconcile_credential_episode(existing, actor, additional_events=additional_events)
            return {"event_id": event["event_id"], "case": refreshed, "case_id": refreshed.get("case_id"), "duplicate_episode": True, "detection": detection_result, "episode_id": episode_id}
        case = {
            "schema_version": SCHEMA_VERSION,
            "case_type": "credential_stuffing",
            "case_id": f"case_{uuid.uuid4().hex}",
            "episode_id": episode_id,
            "correlation_id": f"corr_{uuid.uuid4().hex}",
            "event": event,
            "owner": actor_record(actor),
            "assignment_version": 0,
            "status": "detected",
            "analyst_notes": [],
            "decision_history": [],
            "response": {"status": "not_proposed", "execution": None, "history": []},
            "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None},
            "report_id": None,
            "created_at": utc_now(),
            "updated_at": utc_now(),
            "audit_events": [],
        }
        detection = detection_result.get("detection", detection_result)
        case["detection"] = {
            "is_credential_stuffing": True,
            "confidence": detection.get("confidence"),
            "risk_score": detection.get("risk_score"),
            "severity": detection.get("severity"),
            "mode": detection.get("detection_source", "rule_based"),
            "detector_version": "credential-rules-1.0",
            "status": "completed",
        }
        case["evidence"] = {
            "items": detection.get("evidence", []),
            "observed_facts": detection.get("features", {}),
            "window_minutes": 5,
            "event_time": event_time,
            "limitations": ["Failed-login patterns indicate suspicious activity; they do not confirm account compromise."],
        }
        self._audit(case, "credential_detection_completed", actor, "credential_stuffing", {"mode": case["detection"]["mode"], "detector_version": "credential-rules-1.0"})
        stored = self.store.save_new(case)
        reconciled = self._reconcile_credential_episode(stored, actor, additional_events=additional_events)
        return {"event_id": event["event_id"], "case": reconciled, "case_id": reconciled.get("case_id"), "detection": detection_result, "episode_id": episode_id}

    def submit_ransomware(self, payload: Dict[str, Any], actor: Dict[str, Any]) -> Dict[str, Any]:
        """Persist one inert behavioral telemetry event through the shared case path."""
        required = ("event_id", "event_time", "host_id", "process_id", "process_name", "command")
        if any(not str(payload.get(field) or "").strip() for field in required):
            raise ValueError("event_id, event_time, host_id, process_id, process_name, and command are required")
        command = str(payload["command"]).strip()
        if len(command) > 20_000:
            raise ValueError("command must be at most 20000 characters")
        event = {
            "schema_version": payload.get("schema_version", "ransomware-telemetry-1.0"),
            "event_kind": "ransomware_behavior",
            "event_id": str(payload["event_id"]),
            "event_time": payload["event_time"],
            "ingested_at": utc_now(),
            "source": payload.get("source") or "ransomware_telemetry_api",
            "source_namespace": str(payload.get("source_namespace") or payload.get("source") or "ransomware_telemetry_api"),
            "source_record_id": payload.get("source_record_id") or payload["event_id"],
            "source_event_id": payload.get("source_event_id") or payload["event_id"],
            "provenance": payload.get("provenance") or {},
            "host_id": str(payload["host_id"]),
            "process_id": str(payload["process_id"]),
            "process_name": str(payload["process_name"]),
            "user": payload.get("user"),
            "command": command,
            "behavior": copy.deepcopy(payload.get("behavior") or {}),
            "observed_evidence": list(payload.get("observed_evidence") or []),
        }
        existing = self.store.find_by_event(event["event_id"])
        if existing:
            if not self.store._same_event(existing, event):
                raise EventConflict("event_id is already associated with a different payload")
            return {"event_id": event["event_id"], "case": existing, "case_id": existing.get("case_id"), "duplicate": True}
        try:
            try:
                from agents.ransomware_orchestrator_agent import get_ransomware_orchestrator_agent
            except ImportError:
                from backend.agents.ransomware_orchestrator_agent import get_ransomware_orchestrator_agent
            orchestrator = get_ransomware_orchestrator_agent()
            result = orchestrator.process_command(command, event["event_id"], event["host_id"], include_response=False)
            pipeline = result.get("pipeline_results") or {}
            detection = pipeline.get("detection") or {}
            if result.get("status") == "error" or detection.get("status") in {"error", "failed"} or not isinstance(detection.get("is_ransomware"), bool):
                raise RuntimeError(detection.get("error") or result.get("error") or "Ransomware detection did not produce a valid assessment")
            mode = "model" if detection.get("model_used") in {"ml_model", "model"} else "heuristic" if detection.get("model_used") == "rule_based" else "unavailable"
            evidence = list(event["observed_evidence"])
            evidence.extend((detection.get("features") or {}).get("suspicious_keywords", []))
            explanation = pipeline.get("explainability") or {}
            evidence.extend(explanation.get("evidence") or explanation.get("detected_indicators") or [])
            case = {
                "schema_version": SCHEMA_VERSION,
                "case_type": "ransomware",
                "case_id": f"case_{uuid.uuid4().hex}",
                "correlation_id": f"corr_{uuid.uuid4().hex}",
                "event": event,
                "owner": actor_record(actor),
                "assignment_version": 0,
                "status": "detected",
                "analyst_notes": [],
                "decision_history": [],
                "response": {"status": "not_proposed", "execution": None, "history": []},
                "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None},
                "report_id": None,
                "created_at": utc_now(),
                "updated_at": utc_now(),
                "detection": {
                    "is_ransomware": detection["is_ransomware"],
                    "confidence": detection.get("confidence"),
                    "risk_score": detection.get("risk_score"),
                    "severity": detection.get("severity"),
                    "mode": mode,
                    "model_used": detection.get("model_used"),
                    "detector_version": getattr(orchestrator, "VERSION", "ransomware-rules-1.0"),
                    "status": "completed",
                },
                "evidence": {
                    "items": evidence,
                    "observed_facts": {"host_id": event["host_id"], "process_id": event["process_id"], "process_name": event["process_name"], "behavior": event["behavior"]},
                    "event_time": event["event_time"],
                    "ingested_at": event["ingested_at"],
                    "provenance": event["provenance"],
                    "pipeline": json_safe(pipeline),
                    "limitations": ["Behavioral telemetry is inert metadata; suspicious behavior is not proof of a completed ransomware attack."],
                },
                "pipeline_trace": json_safe(result),
                "audit_events": [],
            }
            self._audit(case, "ransomware_detection_completed", actor, "ransomware" if detection["is_ransomware"] else "not_confirmed", {"mode": mode, "detector_version": case["detection"]["detector_version"]})
        except Exception as exc:
            case = {
                "schema_version": SCHEMA_VERSION,
                "case_type": "ransomware",
                "case_id": f"case_{uuid.uuid4().hex}",
                "correlation_id": f"corr_{uuid.uuid4().hex}",
                "event": event,
                "owner": actor_record(actor),
                "assignment_version": 0,
                "status": "detection_failed",
                "analyst_notes": [], "decision_history": [],
                "response": {"status": "not_proposed", "execution": None, "history": []},
                "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None},
                "report_id": None, "created_at": utc_now(), "updated_at": utc_now(),
                "detection": {"status": "failed", "error": str(exc), "mode": "unavailable", "detector_version": "ransomware-rules-1.0"},
                "evidence": {"items": [], "status": "unavailable", "limitations": ["Detection failed; this event was not classified safe."]},
                "audit_events": [],
            }
            self._audit(case, "ransomware_detection_failed", actor, "failed", {"error_type": exc.__class__.__name__})
        stored = self.store.save_new(case)
        return {"event_id": event["event_id"], "case": stored, "case_id": stored.get("case_id"), "detection": stored.get("detection"), "duplicate": False}

    def submit_malware(self, payload: Dict[str, Any], actor: Dict[str, Any]) -> Dict[str, Any]:
        """Run the existing malware detector without invoking response actions."""
        required = ("event_id", "event_time", "filename", "file_hash", "file_type")
        if any(not str(payload.get(field) or "").strip() for field in required):
            raise ValueError("event_id, event_time, filename, file_hash, and file_type are required")
        if int(payload.get("file_size", 0)) < 0:
            raise ValueError("file_size must be non-negative")
        metadata = copy.deepcopy(payload.get("metadata") or {})
        event = {
            "schema_version": payload.get("schema_version", "malware-telemetry-1.0"),
            "event_kind": "malware_metadata",
            "event_id": str(payload["event_id"]),
            "event_time": payload["event_time"],
            "ingested_at": utc_now(),
            "source": payload.get("source") or "malware_telemetry_api",
            "source_namespace": str(payload.get("source_namespace") or payload.get("source") or "malware_telemetry_api"),
            "source_record_id": payload.get("source_record_id") or payload["event_id"],
            "source_event_id": payload.get("source_event_id") or payload["event_id"],
            "provenance": payload.get("provenance") or {},
            "sample_id": payload.get("sample_id") or payload["event_id"],
            "filename": str(payload["filename"]),
            "file_hash": str(payload["file_hash"]),
            "file_size": int(payload.get("file_size", 0)),
            "file_type": str(payload["file_type"]),
            "metadata": metadata,
            "analysis_type": payload.get("analysis_type") or ("behavioral" if payload.get("behavior") else "file_metadata"),
            "behavior": copy.deepcopy(payload.get("behavior") or {}),
            "observed_evidence": list(payload.get("observed_evidence") or []),
        }
        existing = self.store.find_by_event(event["event_id"])
        if existing:
            if not self.store._same_event(existing, event):
                raise EventConflict("event_id is already associated with a different payload")
            return {"event_id": event["event_id"], "case": existing, "case_id": existing.get("case_id"), "detection": existing.get("detection"), "duplicate": True}
        try:
            try:
                from agents.malware_orchestrator_agent import get_malware_orchestrator_agent
            except ImportError:
                from backend.agents.malware_orchestrator_agent import get_malware_orchestrator_agent
            orchestrator = get_malware_orchestrator_agent()
            detector_input = {"filename": event["filename"], "file_hash": event["file_hash"], "file_size": event["file_size"], "file_type": event["file_type"], **metadata}
            if event["analysis_type"] == "behavioral":
                detector_input.update(event["behavior"])
                result = orchestrator.process_behavioral_sample(detector_input, sample_id=event["sample_id"], include_response=False)
            else:
                result = orchestrator.process_sample(detector_input, sample_id=event["sample_id"], include_response=False)
            pipeline = result.get("pipeline_results") or {}
            detection = pipeline.get("detection") or {}
            if result.get("status") == "error" or detection.get("status") == "error" or not isinstance(detection.get("is_malware"), bool):
                raise RuntimeError(detection.get("error") or result.get("error") or "Malware detection did not produce a valid assessment")
            mode = "model" if detection.get("model_used") not in {None, "none", "rule_based"} else "heuristic"
            explanation = pipeline.get("explainability") or {}
            evidence = list(event["observed_evidence"])
            evidence.extend(explanation.get("evidence") or [])
            case = {
                "schema_version": SCHEMA_VERSION, "case_type": "malware", "case_id": f"case_{uuid.uuid4().hex}",
                "correlation_id": f"corr_{uuid.uuid4().hex}", "event": event, "owner": actor_record(actor),
                "assignment_version": 0, "status": "detected", "analyst_notes": [], "decision_history": [],
                "response": {"status": "not_proposed", "execution": None, "history": []},
                "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None},
                "report_id": None, "created_at": utc_now(), "updated_at": utc_now(),
                "detection": {"is_malware": detection["is_malware"], "confidence": detection.get("confidence"), "risk_score": detection.get("risk_score"), "severity": detection.get("severity"), "mode": mode, "model_used": detection.get("model_used"), "detector_version": "malware-detector-1.0", "status": "completed"},
                "evidence": {"items": evidence, "observed_facts": {"filename": event["filename"], "file_hash": event["file_hash"], "file_size": event["file_size"], "file_type": event["file_type"], "metadata": metadata, "behavior": event["behavior"]}, "event_time": event["event_time"], "ingested_at": event["ingested_at"], "provenance": event["provenance"], "pipeline": json_safe(pipeline), "limitations": ["Metadata and behavioral telemetry are inert observations; this result does not confirm infection."]},
                "pipeline_trace": json_safe(result), "audit_events": [],
            }
            self._audit(case, "malware_detection_completed", actor, "malware" if detection["is_malware"] else "not_confirmed", {"mode": mode, "detector_version": "malware-detector-1.0"})
        except Exception as exc:
            case = {
                "schema_version": SCHEMA_VERSION, "case_type": "malware", "case_id": f"case_{uuid.uuid4().hex}", "correlation_id": f"corr_{uuid.uuid4().hex}", "event": event, "owner": actor_record(actor), "assignment_version": 0, "status": "detection_failed", "analyst_notes": [], "decision_history": [], "response": {"status": "not_proposed", "execution": None, "history": []}, "report": {"status": "not_requested", "report_id": None, "case_version": None, "case_updated_at": None, "requested_at": None, "generated_at": None, "error": None}, "report_id": None, "created_at": utc_now(), "updated_at": utc_now(), "detection": {"status": "failed", "error": str(exc), "mode": "unavailable", "detector_version": "malware-detector-1.0"}, "evidence": {"items": [], "status": "unavailable", "limitations": ["Detection failed; this event was not classified safe."]}, "pipeline_trace": {"status": "error", "error_type": exc.__class__.__name__}, "audit_events": [],
            }
            self._audit(case, "malware_detection_failed", actor, "failed", {"error_type": exc.__class__.__name__})
        stored = self.store.save_new(case)
        return {"event_id": event["event_id"], "case": stored, "case_id": stored.get("case_id"), "detection": stored.get("detection"), "duplicate": False}

    def generate_report(self, case_id: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        """Generate or retry the case's shared PDF report idempotently."""
        with self.store._lock:
            case = self.store.get(case_id)
            if not case:
                raise KeyError(case_id)
            existing = case.get("report") or {}
            current_case_version = case.get("updated_at") or utc_now()
            if existing.get("status") == "generated" and existing.get("report_id"):
                try:
                    try:
                        from services.incident_report_generator import get_incident_report_generator
                    except ImportError:
                        from backend.services.incident_report_generator import get_incident_report_generator
                    metadata = get_incident_report_generator().get_report_by_id(existing["report_id"])
                    if (
                        metadata
                        and Path(str(metadata.get("filepath", ""))).is_file()
                        and existing.get("case_version") == current_case_version
                    ):
                        return case
                except Exception:
                    # A missing/unreadable artifact is retryable; do not
                    # silently report a generated PDF that cannot download.
                    pass
            requested_at = existing.get("requested_at") or utc_now()
            report_id = existing.get("report_id") or f"RPT-PHISHING-{case_id}"
            case_version = current_case_version
            generating = {
                "status": "generating",
                "report_id": report_id,
                "case_version": case_version,
                "case_updated_at": case_version,
                "requested_at": requested_at,
                "generated_at": None,
                "error": None,
            }
            self.store.update_report(case_id, generating)
            try:
                try:
                    from services.incident_report_generator import get_incident_report_generator
                except ImportError:
                    from backend.services.incident_report_generator import get_incident_report_generator
                detection = case.get("detection") or {}
                evidence = case.get("evidence") or {}
                execution = (case.get("response") or {}).get("execution") or {}
                response = {
                    "status": (case.get("response") or {}).get("status", "not_proposed"),
                    "execution_mode": "simulated",
                    "actions_executed": execution.get("actions", []),
                    "action_records": [execution] if execution else [],
                }
                pipeline = {
                    "detection": detection,
                    "explainability": {"explanation": evidence.get("explanation"), "evidence": evidence.get("items", []), "iocs": evidence.get("iocs", {}), "keyword_analysis": evidence.get("keywords", {})},
                    "response": response,
                }
                is_credential = case.get("case_type") == "credential_stuffing"
                is_ransomware = case.get("case_type") == "ransomware"
                is_malware = case.get("case_type") == "malware"
                event = case.get("event") or {}
                threat_data = {
                    "threat_id": case_id,
                    "case_id": case_id,
                    "module": case.get("case_type", "phishing"),
                    "type": "malware" if is_malware else "ransomware" if is_ransomware else "credential_stuffing" if is_credential else "phishing",
                    "severity": detection.get("severity", "UNKNOWN"),
                    "confidence": detection.get("confidence", 0),
                    "status": case.get("status"),
                    "case_version": case_version,
                    "analyst_decision": ((case.get("decision_history") or [{}])[-1].get("decision") or "Not recorded"),
                    "response_status": (case.get("response") or {}).get("status", "not_proposed"),
                    "source": (event.get("provenance") or {}).get("source") or event.get("source") or "Synthetic/recorded event",
                    "event_id": event.get("event_id"),
                    "email_subject": event.get("subject"),
                    "email_sender": event.get("sender"),
                    "email_preview": event.get("content", "")[:500],
                    "account": event.get("account"),
                    "source_ip": event.get("source_ip"),
                    "login_outcome": event.get("login_outcome"),
                    "command": event.get("command"),
                    "command_id": event.get("event_id"),
                    "source_host": event.get("host_id"),
                    "process_name": event.get("process_name"),
                    "user": event.get("user"),
                    "filename": event.get("filename"),
                    "file_hash": event.get("file_hash"),
                    "file_size": event.get("file_size", 0),
                    "file_type": event.get("file_type"),
                    "sample_id": event.get("sample_id"),
                    "behavior_categories": ((case.get("detection") or {}).get("features") or {}).get("suspicious_keywords", []),
                    "detected_at": case.get("created_at"),
                }
                report = get_incident_report_generator().generate_incident_report(
                    threat_data,
                    pipeline,
                    report_id=report_id,
                )
                if report is None:
                    raise RuntimeError("Shared PDF generator returned no report")
                generated = {
                    **generating,
                    "status": "generated",
                    "generated_at": getattr(report, "generated_at", utc_now()),
                    "error": None,
                }
                updated = self.store.update_report(case_id, generated)
                if updated is None:
                    raise PersistenceUnavailable("Investigation disappeared during report association")
                return updated
            except Exception as exc:
                failed = {**generating, "status": "failed", "error": f"{exc.__class__.__name__}: {exc}"}
                self.store.update_report(case_id, failed)
                raise

    def get(self, case_id: str) -> Optional[Dict[str, Any]]:
        return self.store.get(case_id)

    @staticmethod
    def _public_import(document: Dict[str, Any]) -> Dict[str, Any]:
        public = {key: copy.deepcopy(value) for key, value in document.items() if key not in {"request_hash", "run_id"}}
        public_records = []
        for record in document.get("records", []):
            item = {key: copy.deepcopy(record[key]) for key in ("source_record_id", "source_namespace", "event_id", "outcome", "case_id", "status", "error", "error_type") if key in record}
            if record.get("state") == "processing" and "outcome" not in item:
                item["outcome"] = "interrupted"
            elif record.get("state") == "pending" and "outcome" not in item:
                item["outcome"] = "pending"
            public_records.append(item)
        public["records"] = public_records
        public["recovery_available"] = any(record.get("state") in {"pending", "processing", "retryable", "failed"} for record in document.get("records", []))
        return json_safe(public)

    @staticmethod
    def _import_summary(records: List[Dict[str, Any]]) -> Dict[str, int]:
        summary = {"total": len(records), "completed": 0, "duplicate": 0, "conflict": 0, "failed": 0}
        for record in records:
            if record.get("outcome") in summary:
                summary[record["outcome"]] += 1
        return summary

    def _process_import(self, import_id: str, actor: Dict[str, Any], resume: bool = False):
        if resume:
            self.store.mark_import_retryable(import_id)
        current = self.store.find_import(import_id)
        if not current:
            raise KeyError(import_id)
        for source_record_id in [item.get("source_record_id") for item in current.get("records", [])]:
            lease_id = f"lease_{uuid.uuid4().hex}"
            claimed = self.store.claim_import_record(import_id, source_record_id, lease_id)
            if not claimed:
                continue
            input_record = claimed.get("input") or {}
            namespace = claimed.get("source_namespace")
            event_id = claimed.get("event_id")
            event_payload = {
                "event_id": event_id,
                "event_time": input_record.get("event_time"),
                "source": current.get("source"),
                "source_namespace": namespace,
                "source_record_id": source_record_id,
                "source_event_id": claimed.get("source_event_id"),
                "provenance": {**(current.get("provenance") or {}), "import_id": import_id, "source_namespace": namespace},
                "email_id": source_record_id,
                "sender": input_record.get("sender"),
                "recipient": input_record.get("recipient"),
                "subject": input_record.get("subject"),
                "content": input_record.get("content"),
                "data_scope": current.get("data_scope") or "operator",
            }
            if current.get("event_kind") == "credential_login":
                event_payload.update({
                    "event_kind": "credential_login",
                    "account": input_record.get("account"),
                    "source_ip": input_record.get("source_ip"),
                    "login_outcome": input_record.get("login_outcome"),
                })
            elif current.get("event_kind") == "ransomware_behavior":
                event_payload.update({
                    "event_kind": "ransomware_behavior",
                    "host_id": input_record.get("host_id"),
                    "process_id": input_record.get("process_id"),
                    "process_name": input_record.get("process_name"),
                    "user": input_record.get("user"),
                    "command": input_record.get("command"),
                    "behavior": input_record.get("behavior") or {},
                    "observed_evidence": input_record.get("observed_evidence") or [],
                })
            elif current.get("event_kind") == "malware_metadata":
                event_payload.update({
                    "event_kind": "malware_metadata",
                    "sample_id": input_record.get("sample_id") or event_id,
                    "filename": input_record.get("filename"),
                    "file_hash": input_record.get("file_hash"),
                    "file_size": input_record.get("file_size", 0),
                    "file_type": input_record.get("file_type"),
                    "metadata": input_record.get("metadata") or {},
                    "analysis_type": input_record.get("analysis_type"),
                    "behavior": input_record.get("behavior") or {},
                    "observed_evidence": input_record.get("observed_evidence") or [],
                })
            try:
                if current.get("event_kind") == "credential_login":
                    all_events = []
                    for candidate in current.get("records", []):
                        item = candidate.get("input") or {}
                        all_events.append({
                            "event_id": candidate.get("event_id"), "event_time": item.get("event_time"),
                            "source": current.get("source"), "source_namespace": candidate.get("source_namespace"),
                            "source_record_id": candidate.get("source_record_id"), "provenance": current.get("provenance") or {},
                            "account": item.get("account"), "source_ip": item.get("source_ip"), "login_outcome": item.get("login_outcome"),
                        })
                    prior = self.store.find_by_episode(self._credential_episode_id(namespace, str(input_record.get("source_ip") or ""), input_record.get("event_time")))
                    outcome_data = self.submit_credential(event_payload, actor, additional_events=all_events)
                    case = outcome_data.get("case")
                    outcome = "duplicate" if prior or outcome_data.get("duplicate_episode") else ("completed" if case else "completed")
                    result = {"state": outcome, "outcome": outcome, "case_id": outcome_data.get("case_id"), "status": (case or {}).get("status"), "detection_mode": ((case or {}).get("detection") or {}).get("mode")}
                elif current.get("event_kind") == "ransomware_behavior":
                    prior = self.store.find_by_event(event_id)
                    outcome_data = self.submit_ransomware(event_payload, actor)
                    case = outcome_data.get("case")
                    outcome = "duplicate" if prior or outcome_data.get("duplicate") else "completed"
                    result = {"state": outcome, "outcome": outcome, "case_id": outcome_data.get("case_id"), "status": (case or {}).get("status"), "detection_mode": ((case or {}).get("detection") or {}).get("mode")}
                elif current.get("event_kind") == "malware_metadata":
                    prior = self.store.find_by_event(event_id)
                    outcome_data = self.submit_malware(event_payload, actor)
                    case = outcome_data.get("case")
                    outcome = "duplicate" if prior or outcome_data.get("duplicate") else ("failed" if (case or {}).get("status") == "detection_failed" else "completed")
                    result = {"state": outcome, "outcome": outcome, "case_id": outcome_data.get("case_id"), "status": (case or {}).get("status"), "detection_mode": ((case or {}).get("detection") or {}).get("mode")}
                else:
                    prior = self.store.find_by_event(event_id)
                    case = self.submit(event_payload, actor)
                    outcome = "failed" if case.get("status") == "detection_failed" else ("duplicate" if prior else "completed")
                    result = {"state": outcome, "outcome": outcome, "case_id": case.get("case_id"), "status": case.get("status")}
            except EventConflict as exc:
                result = {"state": "conflict", "outcome": "conflict", "error": str(exc)}
            except ValueError as exc:
                # The legacy credential detector reports a duplicate event with
                # changed content as ValueError. Promote that specific durable
                # identity conflict to the import contract's conflict state;
                # unrelated detector errors remain failed below.
                if (
                    "event_id is already associated with a different payload" in str(exc)
                    or "event_id is already associated with different login content" in str(exc)
                ):
                    result = {"state": "conflict", "outcome": "conflict", "error": str(exc)}
                else:
                    result = {"state": "failed", "outcome": "failed", "error_type": exc.__class__.__name__}
            except Exception as exc:
                result = {"state": "failed", "outcome": "failed", "error_type": exc.__class__.__name__}
            self.store.update_import_record(import_id, source_record_id, lease_id, result)
        current = self.store.find_import(import_id)
        if not current:
            raise KeyError(import_id)
        # A concurrent overlapping credential batch can finish after this
        # worker evaluated an event. Reconcile records that completed without
        # a case against the now-durable event window. This creates at most
        # one episode through the unique episode index and does not rerun
        # records that already have a durable case association.
        reconciled_records = copy.deepcopy(current.get("records", []))
        records_changed = False
        if current.get("event_kind") == "credential_login":
            additional_events = [
                {
                    "event_id": item.get("event_id"),
                    "event_time": (item.get("input") or {}).get("event_time"),
                    "source": current.get("source"),
                    "source_namespace": item.get("source_namespace"),
                    "source_record_id": item.get("source_record_id"),
                    "account": (item.get("input") or {}).get("account"),
                    "source_ip": (item.get("input") or {}).get("source_ip"),
                    "login_outcome": (item.get("input") or {}).get("login_outcome"),
                }
                for item in reconciled_records
            ]
            for item in reconciled_records:
                if item.get("state") != "completed" or item.get("case_id"):
                    continue
                input_record = item.get("input") or {}
                try:
                    reconciled = self.submit_credential(
                        {
                            "event_id": item.get("event_id"),
                            "event_time": input_record.get("event_time"),
                            "source": current.get("source"),
                            "source_namespace": item.get("source_namespace"),
                            "source_record_id": item.get("source_record_id"),
                            "source_event_id": item.get("source_event_id"),
                            "provenance": {**(current.get("provenance") or {}), "import_id": import_id},
                            "account": input_record.get("account"),
                            "source_ip": input_record.get("source_ip"),
                            "login_outcome": input_record.get("login_outcome"),
                        },
                        actor,
                        additional_events=additional_events,
                    )
                    if reconciled.get("case_id"):
                        item["case_id"] = reconciled["case_id"]
                        item["status"] = (reconciled.get("case") or {}).get("status")
                        item["outcome"] = "duplicate" if reconciled.get("duplicate_episode") else "completed"
                        records_changed = True
                except Exception:
                    # The original durable record result remains authoritative;
                    # reconciliation is best-effort and never turns a visible
                    # completed/failed result into an invented success.
                    continue
        summary = self._import_summary(reconciled_records if records_changed else current.get("records", []))
        terminal = all(item.get("state") in {"completed", "duplicate", "conflict", "failed"} for item in current.get("records", []))
        status = "completed" if terminal and summary["failed"] == 0 and summary["conflict"] == 0 else ("partial" if terminal else "processing")
        audit_events = current.get("audit_events", [])
        if resume:
            audit_events = audit_events + [{"audit_id": f"audit_{uuid.uuid4().hex}", "event_type": "import_resumed", "import_id": import_id, "actor": actor_record(actor), "timestamp": utc_now(), "outcome": "accepted", "details": {"policy": "stale leases and failed records are retryable"}}]
        if terminal and not any(item.get("event_type") == "import_completed" for item in audit_events):
            audit_events = audit_events + [{"audit_id": f"audit_{uuid.uuid4().hex}", "event_type": "import_completed", "import_id": import_id, "actor": actor_record(actor), "timestamp": utc_now(), "outcome": status, "details": {"summary": summary}}]
        updates = {"summary": summary, "status": status, "updated_at": utc_now(), "audit_events": audit_events}
        if records_changed:
            updates["records"] = reconciled_records
        updated = self.store.update_import(import_id, updates)
        return self._public_import(updated)

    def import_batch(self, payload: Dict[str, Any], actor: Dict[str, Any], event_kind: str = "email"):
        records = payload.get("records") or []
        if len(records) > MAX_IMPORT_RECORDS:
            raise ValueError(f"records must contain at most {MAX_IMPORT_RECORDS} items")
        import_id = payload.get("import_id")
        source = payload.get("source")
        if not import_id or not source or not records:
            raise ValueError("import_id, source, and at least one record are required")
        canonical = {"schema_version": payload.get("schema_version"), "import_id": import_id, "source": source, "event_kind": event_kind, "data_scope": payload.get("data_scope") or "operator", "provenance": payload.get("provenance") or {}, "records": records}
        request_hash = hashlib.sha256(json.dumps(canonical, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()
        existing_import = self.store.find_import(import_id)
        if existing_import:
            if existing_import.get("request_hash") != request_hash:
                raise EventConflict("import_id is already associated with different content")
            return self._public_import(existing_import), True
        namespace = f"{source}::json_batch"
        internal_records = []
        for record in records:
            source_record_id = record["source_record_id"]
            source_event_id = record.get("event_id") or source_record_id
            event_id = f"evt_{hashlib.sha256(f'{namespace}|{source_event_id}'.encode('utf-8')).hexdigest()[:24]}"
            internal_records.append({"source_record_id": source_record_id, "source_event_id": source_event_id, "source_namespace": namespace, "event_id": event_id, "input": copy.deepcopy(record), "state": "pending", "lease_id": None, "lease_at": None})
        submitted_at = utc_now()
        import_document = {"schema_version": payload.get("schema_version") or SCHEMA_VERSION, "import_id": import_id, "source": source, "event_kind": event_kind, "data_scope": payload.get("data_scope") or "operator", "provenance": payload.get("provenance") or {}, "request_hash": request_hash, "status": "processing", "submitted_by": actor_record(actor), "submitted_at": submitted_at, "updated_at": submitted_at, "records": internal_records, "summary": {"total": len(records), "completed": 0, "duplicate": 0, "conflict": 0, "failed": 0}, "audit_events": [{"audit_id": f"audit_{uuid.uuid4().hex}", "event_type": "import_submitted", "import_id": import_id, "actor": actor_record(actor), "timestamp": submitted_at, "outcome": "accepted", "details": {"source": source, "record_count": len(records), "event_kind": event_kind}}]}
        reserved = self.store.save_import(import_document)
        if reserved.get("submitted_at") != submitted_at:
            if reserved.get("request_hash") != request_hash:
                raise EventConflict("import_id is already associated with different content")
            return self._public_import(reserved), True
        return self._process_import(import_id, actor, resume=False), False

    def resume_import(self, import_id: str, actor: Dict[str, Any]):
        return self._process_import(import_id, actor, resume=True)

    def get_import(self, import_id: str):
        document = self.store.find_import(import_id)
        return self._public_import(document) if document else None
    def list_cases(self, **filters: Any) -> Dict[str, Any]:
        return self.store.list_cases(**filters)

    def assign(self, case_id: str, assignee: Optional[Dict[str, Any]], expected_version: int, actor: Dict[str, Any]) -> Dict[str, Any]:
        with self.store._lock:
            case = self.store.get(case_id)
            if not case:
                raise KeyError(case_id)
            if case.get("status") == "closed":
                raise ValueError("Closed investigations cannot be reassigned")
            if int(case.get("assignment_version", 0)) != expected_version:
                raise StateConflict("Case assignment changed since it was loaded")
            case["owner"] = actor_record(assignee) if assignee else None
            self._audit(case, "case_assignment_changed", actor, "assigned" if assignee else "unassigned", {
                "assignee_id": actor_record(assignee).get("user_id") if assignee else None,
            })
            case["updated_at"] = utc_now()
            return self.store.update_assignment(case_id, expected_version, {
                "owner": case.get("owner"),
                "audit_events": case.get("audit_events", []),
                "updated_at": case["updated_at"],
            })

    def _transition(self, case: Dict[str, Any], next_status: str) -> None:
        current = case.get("status")
        if next_status not in CASE_TRANSITIONS.get(current, set()):
            raise ValueError(f"Invalid case transition: {current} -> {next_status}")
        case["status"] = next_status

    def decide(self, case_id: str, decision: str, notes: Optional[str], actor: Dict[str, Any]) -> Dict[str, Any]:
        if decision not in ALLOWED_DECISIONS:
            raise ValueError(f"Invalid analyst decision: {decision}")
        with self.store._lock:
            case = self.store.get(case_id)
            if not case:
                raise KeyError(case_id)
            expected_status = case.get("status")
            if expected_status not in {"detected", "under_review"}:
                raise ValueError(f"Analyst decision is not allowed while case is {case.get('status')}")
            positive_detection = (
                case.get("detection", {}).get("is_credential_stuffing")
                if case.get("case_type") == "credential_stuffing"
                else case.get("detection", {}).get("is_ransomware")
                if case.get("case_type") == "ransomware"
                else case.get("detection", {}).get("is_malware")
                if case.get("case_type") == "malware"
                else case.get("detection", {}).get("is_phishing")
            )
            if decision == "true_positive" and not positive_detection:
                raise ValueError("A true-positive response requires a completed positive detection")
            if case.get("status") == "detected":
                self._transition(case, "under_review")
            decision_entry = {"decision_id": f"decision_{uuid.uuid4().hex}", "decision": decision, "notes": notes, "actor": actor_record(actor), "timestamp": utc_now()}
            case.setdefault("decision_history", []).append(decision_entry)
            if notes:
                case.setdefault("analyst_notes", []).append({"text": notes, "actor": actor_record(actor), "timestamp": decision_entry["timestamp"]})
            if decision == "true_positive":
                self._transition(case, "response_pending")
                if case.get("case_type") == "credential_stuffing":
                    proposed_actions = ["simulated_ip_block_recommendation", "simulated_account_notification"]
                elif case.get("case_type") == "ransomware":
                    proposed_actions = ["simulated_host_isolation_recommendation", "simulated_process_termination_recommendation"]
                elif case.get("case_type") == "malware":
                    proposed_actions = ["simulated_file_quarantine_recommendation", "simulated_indicator_block_recommendation"]
                else:
                    proposed_actions = ["simulated_email_quarantine", "simulated_sender_notification"]
                case["response"] = {"status": "proposed", "proposal_version": 1, "proposal_hash": _proposal_hash(proposed_actions), "proposed_actions": proposed_actions, "execution": None, "history": []}
            elif decision == "false_positive":
                self._transition(case, "closed")
                case["response"] = {"status": "not_required", "execution": None, "history": []}
            else:
                case["response"] = {"status": "not_required", "execution": None, "history": []}
            self._audit(case, "analyst_decision", actor, decision, {"decision_id": decision_entry["decision_id"]})
            case["updated_at"] = utc_now()
            return self.store.update_transition(case_id, expected_status, case)

    def approve_response(self, case_id: str, approved: bool, actor: Dict[str, Any], notes: Optional[str] = None, expected_proposal_version: Optional[int] = None) -> Dict[str, Any]:
        with self.store._lock:
            case = self.store.get(case_id)
            if not case:
                raise KeyError(case_id)
            expected_status = case.get("status")
            if expected_status != "response_pending":
                raise ValueError(f"Response approval is not allowed while case is {case.get('status')}")
            response = case.get("response") or {}
            proposal_version = int(response.get("proposal_version", 1))
            proposal_hash = _proposal_hash(response.get("proposed_actions", []))
            if expected_proposal_version is not None and expected_proposal_version != proposal_version:
                raise StateConflict("Response proposal changed since it was loaded")
            next_status = "response_approved" if approved else "response_rejected"
            self._transition(case, next_status)
            case["response"]["status"] = "approved" if approved else "rejected"
            case["response"]["approval"] = {"approved": approved, "notes": notes, "actor": actor_record(actor), "timestamp": utc_now(), "proposal_version": proposal_version, "proposal_hash": proposal_hash}
            case["response"]["approved_proposal_version"] = proposal_version
            case["response"]["approved_proposal_hash"] = proposal_hash
            self._audit(case, "response_approval", actor, "approved" if approved else "rejected", {"notes": notes})
            case["updated_at"] = utc_now()
            return self.store.update_transition(case_id, expected_status, case)

    def execute_response(self, case_id: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        with self.store._lock:
            case = self.store.get(case_id)
            if not case:
                raise KeyError(case_id)
            expected_status = case.get("status")
            if expected_status != "response_approved":
                raise ValueError(f"Response execution is not allowed while case is {case.get('status')}")
            if case.get("response", {}).get("execution"):
                return case
            response = case.get("response") or {}
            current_hash = _proposal_hash(response.get("proposed_actions", []))
            if response.get("approved_proposal_hash") != current_hash or response.get("approved_proposal_version") != response.get("proposal_version"):
                raise StateConflict("Response proposal changed after approval; approval is invalid")
            execution = {"execution_id": f"exec_{uuid.uuid4().hex}", "status": "simulated_completed", "execution_mode": "simulated", "actions": case.get("response", {}).get("proposed_actions", []), "actor": actor_record(actor), "timestamp": utc_now(), "real_enforcement": False}
            self._transition(case, "response_completed")
            case["response"]["status"] = "simulated_completed"
            case["response"]["execution"] = execution
            case["response"].setdefault("history", []).append(execution)
            self._audit(case, "simulated_response_execution", actor, "simulated_completed", {"execution_id": execution["execution_id"], "execution_mode": "simulated"})
            case["updated_at"] = utc_now()
            return self.store.update_transition(case_id, expected_status, case)


def get_phishing_investigation_service() -> PhishingInvestigationService:
    return PhishingInvestigationService()

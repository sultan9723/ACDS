"""Versioned, bounded phishing runbook knowledge for the read-only assistant."""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any, Dict, Optional

try:
    from pymongo import DESCENDING
    from pymongo.errors import DuplicateKeyError
except ImportError:  # pragma: no cover - pymongo is required in deployments
    DESCENDING = -1
    DuplicateKeyError = type("DuplicateKeyError", (Exception,), {})

try:
    from services.phishing_investigation_service import (
        PersistenceUnavailable,
        StateConflict,
        actor_record,
        get_phishing_investigation_store,
        json_safe,
        utc_now,
    )
except ImportError:
    from backend.services.phishing_investigation_service import (
        PersistenceUnavailable,
        StateConflict,
        actor_record,
        get_phishing_investigation_store,
        json_safe,
        utc_now,
    )


KNOWLEDGE_COLLECTION = "phishing_knowledge_runbooks"
KNOWLEDGE_SCHEMA_VERSION = "1.0"
MAX_GUIDANCE_ITEMS = 12
MAX_GUIDANCE_LENGTH = 1_000


def _authorized(actor: Dict[str, Any], *, publish: bool = False) -> None:
    role = str(actor.get("role", "user"))
    allowed = {"admin"} if publish else {"admin", "analyst", "viewer"}
    if role not in allowed:
        raise PermissionError("Phishing knowledge access is not available for this role")


def _bounded_projection(record: Dict[str, Any]) -> Dict[str, Any]:
    guidance = [
        {"step_id": str(item.get("step_id") or "")[:80], "text": str(item.get("text") or "")[:MAX_GUIDANCE_LENGTH]}
        for item in (record.get("guidance") or [])[:MAX_GUIDANCE_ITEMS]
    ]
    return {
        "schema_version": record.get("schema_version"),
        "runbook_id": record.get("runbook_id"),
        "version": int(record.get("version", 0)),
        "title": str(record.get("title") or "")[:200],
        "owner": copy.deepcopy(record.get("owner")),
        "source": copy.deepcopy(record.get("source")),
        "approval_state": record.get("approval_state"),
        "review_date": record.get("review_date"),
        "applicability": copy.deepcopy(record.get("applicability")),
        "guidance": guidance,
        "created_at": record.get("created_at"),
        "approved_at": record.get("approved_at"),
        "approved_by": copy.deepcopy(record.get("approved_by")),
        "retired_at": record.get("retired_at"),
        "retired_by": copy.deepcopy(record.get("retired_by")),
    }


class PhishingKnowledgeService:
    """Use the configured investigation persistence boundary; do not query freely."""

    def __init__(self, case_store=None):
        self.case_store = case_store or get_phishing_investigation_store()

    @property
    def is_durable(self) -> bool:
        return self.case_store.is_durable

    def _collection(self):
        return self.case_store._require_collection(KNOWLEDGE_COLLECTION)

    def _local_records(self, data: Dict[str, Any]) -> list[Dict[str, Any]]:
        return data.setdefault("knowledge_runbooks", [])

    def _find(self, runbook_id: str, version: int) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            found = self._collection().find_one({"runbook_id": runbook_id, "version": int(version)})
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next(
                (
                    copy.deepcopy(item)
                    for item in self._local_records(self.case_store._read_local())
                    if item.get("runbook_id") == runbook_id and int(item.get("version", 0)) == int(version)
                ),
                None,
            )

    def create_version(self, runbook_id: str, payload: Dict[str, Any], actor: Dict[str, Any]) -> Dict[str, Any]:
        _authorized(actor)
        if str(actor.get("role")) not in {"admin", "analyst"}:
            raise PermissionError("Analyst or admin role required to create a runbook draft")
        runbook_id = str(runbook_id or "").strip()
        if not runbook_id or len(runbook_id) > 160:
            raise ValueError("runbook_id is required and bounded")
        guidance = payload.get("guidance") or []
        if not 1 <= len(guidance) <= MAX_GUIDANCE_ITEMS:
            raise ValueError("guidance must contain between 1 and 12 items")
        bounded_guidance = []
        for item in guidance:
            step_id = str(item.get("step_id") or "").strip()
            text = str(item.get("text") or "").strip()
            if not step_id or len(step_id) > 80 or not text or len(text) > MAX_GUIDANCE_LENGTH:
                raise ValueError("runbook guidance item is invalid or exceeds limits")
            bounded_guidance.append({"step_id": step_id, "text": text})
        applicability = copy.deepcopy(payload.get("applicability") or {})
        if applicability.get("case_type") != "phishing":
            raise ValueError("This knowledge slice is limited to phishing cases")
        source = copy.deepcopy(payload.get("source") or {})
        if not source.get("type") or len(str(source.get("name") or "")) > 200:
            raise ValueError("A bounded source type and name are required")
        review_date = str(payload.get("review_date") or "")
        try:
            datetime.fromisoformat(review_date)
        except ValueError as exc:
            raise ValueError("review_date must use ISO date format") from exc

        with self.case_store._lock:
            if self.is_durable:
                collection = self._collection()
                self.case_store._assert_writes_allowed(collection)
                latest = collection.find_one({"runbook_id": runbook_id}, sort=[("version", DESCENDING)], projection={"version": 1})
                version = int((latest or {}).get("version", 0)) + 1
            else:
                data = self.case_store._read_local()
                records = self._local_records(data)
                version = max((int(item.get("version", 0)) for item in records if item.get("runbook_id") == runbook_id), default=0) + 1
            document = {
                "schema_version": KNOWLEDGE_SCHEMA_VERSION,
                "runbook_id": runbook_id,
                "version": version,
                "title": str(payload.get("title") or "")[:200],
                "owner": actor_record(actor),
                "source": {"type": str(source.get("type"))[:80], "name": str(source.get("name") or "")[:200], "reference": str(source.get("reference") or "")[:300]},
                "approval_state": "draft",
                "review_date": review_date,
                "applicability": {
                    "case_type": "phishing",
                    "severities": [str(value)[:20] for value in (applicability.get("severities") or [])[:8]],
                    "detector_statuses": [str(value)[:30] for value in (applicability.get("detector_statuses") or ["completed"])[:4]],
                },
                "guidance": bounded_guidance,
                "created_at": utc_now(),
                "approved_at": None,
                "approved_by": None,
                "retired_at": None,
                "retired_by": None,
            }
            if self.is_durable:
                try:
                    collection.create_index([("runbook_id", 1), ("version", 1)], unique=True, name="knowledge_runbook_version_unique")
                    collection.insert_one(copy.deepcopy(document))
                except DuplicateKeyError as exc:
                    raise StateConflict("Runbook version changed while the draft was created") from exc
                except Exception as exc:
                    raise PersistenceUnavailable("Durable phishing knowledge write failed") from exc
            else:
                records.append(copy.deepcopy(document))
                self.case_store._write_local(data)
            return _bounded_projection(document)

    def publish(self, runbook_id: str, version: int, actor: Dict[str, Any]) -> Dict[str, Any]:
        _authorized(actor, publish=True)
        with self.case_store._lock:
            now = utc_now()
            if self.is_durable:
                collection = self._collection()
                self.case_store._assert_writes_allowed(collection)
                target = collection.find_one({"runbook_id": runbook_id, "version": int(version)})
                if not target:
                    raise KeyError((runbook_id, version))
                if target.get("approval_state") != "draft":
                    raise StateConflict("Only a draft runbook version can be published")
                updated = collection.find_one_and_update(
                    {"runbook_id": runbook_id, "version": int(version), "approval_state": "draft"},
                    {"$set": {"approval_state": "approved", "approved_at": now, "approved_by": actor_record(actor)}},
                    return_document=True,
                )
                if not updated:
                    raise StateConflict("Runbook version changed before publication")
                collection.update_many(
                    {"runbook_id": runbook_id, "version": {"$lt": int(version)}, "approval_state": "approved"},
                    {"$set": {"approval_state": "retired", "retired_at": now, "retired_by": actor_record(actor)}},
                )
                return _bounded_projection(json_safe(updated))
            data = self.case_store._read_local()
            records = self._local_records(data)
            target = next((item for item in records if item.get("runbook_id") == runbook_id and int(item.get("version", 0)) == int(version)), None)
            if not target:
                raise KeyError((runbook_id, version))
            if target.get("approval_state") != "draft":
                raise StateConflict("Only a draft runbook version can be published")
            target.update({"approval_state": "approved", "approved_at": now, "approved_by": actor_record(actor)})
            for item in records:
                if item is not target and item.get("runbook_id") == runbook_id and int(item.get("version", 0)) < int(version) and item.get("approval_state") == "approved":
                    item.update({"approval_state": "retired", "retired_at": now, "retired_by": actor_record(actor)})
            self.case_store._write_local(data)
            return _bounded_projection(target)

    @staticmethod
    def _applicable(record: Dict[str, Any], case: Dict[str, Any]) -> bool:
        applicability = record.get("applicability") or {}
        case_type = case.get("case_type") or "phishing"
        detection = case.get("detection") or {}
        severities = applicability.get("severities") or []
        statuses = applicability.get("detector_statuses") or []
        return (
            case_type == applicability.get("case_type") == "phishing"
            and (not severities or detection.get("severity") in severities)
            and (not statuses or detection.get("status") in statuses)
        )

    def lookup_current(self, case: Dict[str, Any], actor: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        _authorized(actor)
        if self.is_durable:
            candidates = self._collection().find({"approval_state": "approved", "applicability.case_type": "phishing"}).sort("version", DESCENDING).limit(20)
            records = [json_safe(item) for item in candidates]
        else:
            with self.case_store._lock:
                records = sorted(
                    (copy.deepcopy(item) for item in self._local_records(self.case_store._read_local()) if item.get("approval_state") == "approved"),
                    key=lambda item: int(item.get("version", 0)),
                    reverse=True,
                )[:20]
        record = next((item for item in records if self._applicable(item, case)), None)
        return _bounded_projection(record) if record else None

    def resolve_historical(self, runbook_id: str, version: int, actor: Dict[str, Any]) -> Dict[str, Any]:
        _authorized(actor)
        record = self._find(runbook_id, version)
        if not record or record.get("approval_state") not in {"approved", "retired"}:
            raise KeyError((runbook_id, version))
        return _bounded_projection(record)


_knowledge_service: Optional[PhishingKnowledgeService] = None


def get_phishing_knowledge_service() -> PhishingKnowledgeService:
    global _knowledge_service
    if _knowledge_service is None:
        _knowledge_service = PhishingKnowledgeService()
    return _knowledge_service

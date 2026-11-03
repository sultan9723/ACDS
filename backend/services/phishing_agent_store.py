"""Agent-run persistence adapter on top of the existing phishing store."""

from __future__ import annotations

import copy
from typing import Any, Dict, Optional

try:
    from pymongo.errors import DuplicateKeyError
except ImportError:  # pragma: no cover
    DuplicateKeyError = type("DuplicateKeyError", (Exception,), {})

try:
    from services.phishing_investigation_service import PersistenceUnavailable, StateConflict, json_safe, utc_now
except ImportError:
    from backend.services.phishing_investigation_service import PersistenceUnavailable, StateConflict, json_safe, utc_now


AGENT_RUN_COLLECTION = "phishing_investigation_agent_runs"


class PhishingAgentRunStore:
    """Persist runs in the same configured Mongo/local persistence boundary."""

    def __init__(self, case_store):
        self.case_store = case_store

    @property
    def is_durable(self):
        return self.case_store.is_durable

    def get_case(self, case_id: str):
        return self.case_store.get(case_id)

    def find_agent_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        if self.is_durable:
            found = self.case_store._require_collection(AGENT_RUN_COLLECTION).find_one({"run_id": run_id})
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self.case_store._read_local().get("agent_runs", []) if item.get("run_id") == run_id), None)

    def find_agent_run_by_request(self, case_id: str, actor_id: str, request_key: str):
        query = {"case_id": case_id, "actor_id": str(actor_id), "request_key": request_key}
        if self.is_durable:
            found = self.case_store._require_collection(AGENT_RUN_COLLECTION).find_one(query)
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self.case_store._read_local().get("agent_runs", []) if all(item.get(k) == v for k, v in query.items())), None)
    def find_active_agent_run(self, case_id: str, actor_id: str):
        query = {"case_id": case_id, "actor_id": str(actor_id), "active": True}
        if self.is_durable:
            found = self.case_store._require_collection(AGENT_RUN_COLLECTION).find_one(query)
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self.case_store._read_local().get("agent_runs", []) if all(item.get(k) == v for k, v in query.items())), None)

    def save(self, document):
        if self.is_durable:
            collection = self.case_store._require_collection(AGENT_RUN_COLLECTION)
            self.case_store._assert_writes_allowed(collection)
            try:
                collection.create_index("run_id", unique=True)
                collection.create_index([("case_id", 1), ("actor_id", 1), ("active", 1)], unique=True, partialFilterExpression={"active": True})
                collection.insert_one(copy.deepcopy(document))
            except DuplicateKeyError as exc:
                raise StateConflict("An assistant run is already active for this case and actor") from exc
            except Exception as exc:
                raise PersistenceUnavailable("Durable assistant run write failed") from exc
            return copy.deepcopy(document)
        with self.case_store._lock:
            data = self.case_store._read_local()
            if document.get("active") and any(item.get("case_id") == document.get("case_id") and item.get("actor_id") == document.get("actor_id") and item.get("active") for item in data.setdefault("agent_runs", [])):
                raise StateConflict("An assistant run is already active for this case and actor")
            data["agent_runs"].append(copy.deepcopy(document))
            self.case_store._write_local(data)
            return copy.deepcopy(document)

    def update(self, run_id: str, worker_id: str, updates):
        if self.is_durable:
            collection = self.case_store._require_collection(AGENT_RUN_COLLECTION)
            self.case_store._assert_writes_allowed(collection)
            try:
                result = collection.update_one({"run_id": run_id, "worker_id": worker_id}, {"$set": copy.deepcopy(updates)})
            except Exception as exc:
                raise PersistenceUnavailable("Durable assistant run update failed") from exc
            if result.matched_count != 1:
                raise StateConflict("Assistant run lease changed before its result was saved")
            return self.find_agent_run(run_id)
        with self.case_store._lock:
            data = self.case_store._read_local()
            target = next((item for item in data.setdefault("agent_runs", []) if item.get("run_id") == run_id and item.get("worker_id") == worker_id), None)
            if not target:
                raise StateConflict("Assistant run lease changed before its result was saved")
            target.update(copy.deepcopy(updates))
            self.case_store._write_local(data)
            return copy.deepcopy(target)

    def request_cancel(self, run_id: str):
        if self.is_durable:
            collection = self.case_store._require_collection(AGENT_RUN_COLLECTION)
            self.case_store._assert_writes_allowed(collection)
            try:
                collection.update_one({"run_id": run_id, "active": True}, {"$set": {"cancel_requested": True, "updated_at": utc_now()}})
            except Exception as exc:
                raise PersistenceUnavailable("Durable assistant cancellation failed") from exc
            return self.find_agent_run(run_id)
        with self.case_store._lock:
            data = self.case_store._read_local()
            target = next((item for item in data.setdefault("agent_runs", []) if item.get("run_id") == run_id and item.get("active")), None)
            if target:
                target.update({"cancel_requested": True, "updated_at": utc_now()})
                self.case_store._write_local(data)
            return copy.deepcopy(target) if target else None

    def related_cases(self, case_id: str, query_type: str, limit: int):
        current = self.get_case(case_id) or {}
        event = current.get("event") or {}
        field_name = {"sender": "sender", "domain": "sender", "subject_token": "subject", "event_source": "source"}.get(query_type)
        if not field_name:
            raise ValueError("Unsupported related-case query type")
        value = str(event.get(field_name) or "").strip().lower()
        if not value:
            return []
        if self.is_durable:
            collection = self.case_store._require_collection("phishing_investigations")
            projection = {"_id": 0, "case_id": 1, "status": 1, "owner": 1, "created_at": 1, "updated_at": 1, "event.subject": 1, "detection.severity": 1, "detection.mode": 1, "detection.detector_version": 1}
            docs = collection.find({f"event.{field_name}": value, "case_id": {"$ne": case_id}}, projection).sort([("updated_at", -1), ("case_id", -1)]).limit(int(limit))
            return [self.case_store._queue_item(item) for item in docs]
        with self.case_store._lock:
            matches = []
            for item in self.case_store._read_local().get("cases", []):
                if item.get("case_id") != case_id and str((item.get("event") or {}).get(field_name) or "").strip().lower() == value:
                    matches.append(self.case_store._queue_item(item))
            return sorted(matches, key=lambda item: (item.get("updated_at") or "", item.get("case_id") or ""), reverse=True)[:int(limit)]

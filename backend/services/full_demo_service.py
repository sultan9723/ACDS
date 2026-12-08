"""Bounded four-module synthetic pilot coordinator.

This coordinator only feeds inert, versioned fixtures through the existing
shared investigation service. Analyst decisions, approvals, execution records,
and reports remain owned by that service.
"""

from __future__ import annotations

import copy
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

try:
    from services.phishing_investigation_service import (
        EventConflict,
        get_phishing_investigation_service,
    )
    from services.phishing_test_run_service import GUIDED_DEMO_FIXTURE_VERSION
except ImportError:
    from backend.services.phishing_investigation_service import (
        EventConflict,
        get_phishing_investigation_service,
    )
    from backend.services.phishing_test_run_service import GUIDED_DEMO_FIXTURE_VERSION

FULL_DEMO_COLLECTION = "full_demo_runs"
FULL_DEMO_ACTIVE_SLOT = "single-org-full-demo"
FULL_DEMO_SCHEMA_VERSION = "1.0"
FULL_DEMO_TERMINAL_STATUSES = {"completed", "partial_failure", "failed", "stopped"}
FULL_DEMO_ACTIVE_STATUSES = {"queued", "running", "awaiting_actions", "stopping"}

MODULE_ORDER = ("phishing", "credential_stuffing", "ransomware", "malware")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _actor(actor: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "user_id": str(actor.get("id") or actor.get("user_id") or ""),
        "email": actor.get("email"),
        "role": actor.get("role"),
    }


def _module_record(name: str) -> Dict[str, Any]:
    return {
        "module": name,
        "status": "queued",
        "stage": "queued",
        "case_id": None,
        "import_id": None,
        "report_id": None,
        "case_status": None,
        "response_status": "not_proposed",
        "detection_mode": None,
        "required_action": "run_detection",
        "error": None,
    }


class FullDemoService:
    """Persist and run one bounded parent workflow across all four modules."""

    def __init__(self, investigation_service=None):
        self.investigations = investigation_service or get_phishing_investigation_service()
        self.store = self.investigations.store
        self._threads: Dict[str, threading.Thread] = {}

    def _collection(self):
        return self.store._require_collection(FULL_DEMO_COLLECTION)

    def _ensure_indexes(self):
        collection = self._collection()
        collection.create_index("run_id", unique=True, name="full_demo_run_id")
        collection.create_index(
            [("actor_id", 1), ("request_key", 1)],
            unique=True,
            name="full_demo_actor_request",
        )
        collection.create_index(
            "active_slot",
            unique=True,
            sparse=True,
            name="full_demo_active_slot",
        )
        return collection

    def _find(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.store.is_durable:
            found = self._collection().find_one(query)
            return copy.deepcopy(found) if found else None
        with self.store._lock:
            rows = self.store._read_local().get(FULL_DEMO_COLLECTION, [])
            return copy.deepcopy(next((item for item in rows if all(item.get(k) == v for k, v in query.items())), None))

    def _find_latest(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if self.store.is_durable:
            found = self._collection().find_one(query, sort=[("updated_at", -1)])
            return copy.deepcopy(found) if found else None
        with self.store._lock:
            rows = [
                item for item in self.store._read_local().get(FULL_DEMO_COLLECTION, [])
                if all(item.get(k) == v for k, v in query.items())
            ]
            found = max(rows, key=lambda item: item.get("updated_at", ""), default=None)
            return copy.deepcopy(found) if found else None

    def _save(self, document: Dict[str, Any]) -> None:
        if self.store.is_durable:
            self.store._assert_writes_allowed(self._collection())
            self._ensure_indexes().insert_one(copy.deepcopy(document))
            return
        with self.store._lock:
            data = self.store._read_local()
            data.setdefault(FULL_DEMO_COLLECTION, []).append(copy.deepcopy(document))
            self.store._write_local(data)

    def _update(self, run_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        updates = copy.deepcopy(updates)
        updates["updated_at"] = _now()
        if self.store.is_durable:
            collection = self._collection()
            self.store._assert_writes_allowed(collection)
            unset = {}
            if updates.get("active_slot") is None:
                updates.pop("active_slot", None)
                unset["active_slot"] = ""
            operation = {"$set": updates}
            if unset:
                operation["$unset"] = unset
            collection.update_one({"run_id": run_id}, operation)
            found = collection.find_one({"run_id": run_id})
            return copy.deepcopy(found)
        with self.store._lock:
            data = self.store._read_local()
            target = next(item for item in data.setdefault(FULL_DEMO_COLLECTION, []) if item.get("run_id") == run_id)
            target.update(updates)
            self.store._write_local(data)
            return copy.deepcopy(target)

    @staticmethod
    def _public(run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not run:
            return None
        public = copy.deepcopy(run)
        public.pop("_id", None)
        public.pop("actor_id", None)
        public.pop("request_key", None)
        public.pop("worker_id", None)
        return public

    @staticmethod
    def _authorized(actor: Dict[str, Any]) -> None:
        if str(actor.get("role", "user")) not in {"admin", "analyst"}:
            raise PermissionError("Analyst or admin role required for full demo")

    def start(self, request_key: str, actor: Dict[str, Any]):
        self._authorized(actor)
        actor_id = str(actor.get("id") or actor.get("user_id") or "")
        existing = self._find({"actor_id": actor_id, "request_key": request_key})
        if existing:
            return self._public(existing), True
        active = self._find({"active_slot": FULL_DEMO_ACTIVE_SLOT})
        if active and active.get("status") in FULL_DEMO_ACTIVE_STATUSES:
            raise RuntimeError("A full demo is already active")
        run_id = f"FULL-DEMO-{uuid.uuid4().hex[:12].upper()}"
        document = {
            "schema_version": FULL_DEMO_SCHEMA_VERSION,
            "run_id": run_id,
            "actor_id": actor_id,
            "actor": _actor(actor),
            "request_key": request_key,
            "worker_id": f"full-demo-worker-{uuid.uuid4().hex}",
            "active_slot": FULL_DEMO_ACTIVE_SLOT,
            "fixture_version": GUIDED_DEMO_FIXTURE_VERSION,
            "status": "queued",
            "stage": "queued",
            "terminal": False,
            "cancel_requested": False,
            "modules": [_module_record(name) for name in MODULE_ORDER],
            "started_at": _now(),
            "updated_at": _now(),
            "finished_at": None,
            "real_enforcement": False,
            "assistant_mode": "disabled",
        }
        try:
            self._save(document)
        except Exception as exc:
            existing = self._find({"actor_id": actor_id, "request_key": request_key})
            if existing:
                return self._public(existing), True
            raise RuntimeError("Durable full demo write failed") from exc
        thread = threading.Thread(
            target=self._run,
            args=(run_id, actor),
            daemon=True,
            name=f"full-demo-{run_id}",
        )
        self._threads[run_id] = thread
        thread.start()
        return self._public(document), False

    def current(self, actor):
        self._authorized(actor)
        actor_id = str(actor.get("id") or actor.get("user_id") or "")
        active = self._find({"actor_id": actor_id, "active_slot": FULL_DEMO_ACTIVE_SLOT})
        run = active or self._find_latest({"actor_id": actor_id})
        return self._public(self._refresh(run))

    def get(self, run_id: str, actor):
        self._authorized(actor)
        run = self._find({"run_id": run_id})
        if not run:
            raise KeyError(run_id)
        actor_id = str(actor.get("id") or actor.get("user_id") or "")
        if run.get("actor_id") != actor_id and str(actor.get("role")) != "admin":
            raise PermissionError("Full demo run is owned by another actor")
        return self._public(self._refresh(run))

    def stop(self, run_id: str, actor):
        self._authorized(actor)
        run = self.get(run_id, actor)
        if run.get("status") in FULL_DEMO_TERMINAL_STATUSES:
            return run
        worker = self._threads.get(run_id)
        live_worker = bool(worker and worker.is_alive())
        if not live_worker:
            return self._public(self._update(run_id, {
                "cancel_requested": True,
                "status": "stopped",
                "stage": "stopped",
                "terminal": True,
                "active_slot": None,
                "finished_at": _now(),
            }))
        return self._public(self._update(run_id, {
            "cancel_requested": True,
            "status": "stopping",
            "stage": "stopping",
        }))

    def _refresh(self, run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not run or run.get("status") in FULL_DEMO_TERMINAL_STATUSES:
            return run
        modules = copy.deepcopy(run.get("modules") or [])
        changed = False
        for item in modules:
            case_id = item.get("case_id")
            if not case_id:
                continue
            case = self.investigations.get(case_id)
            if not case:
                continue
            case_status = case.get("status")
            response_status = (case.get("response") or {}).get("status", "not_proposed")
            next_status = item.get("status")
            required_action = item.get("required_action")
            if case_status == "response_completed":
                next_status, required_action = "completed", None
            elif case_status == "response_approved":
                next_status, required_action = "awaiting_execution", "execute_simulated_response"
            elif case_status == "response_pending":
                next_status, required_action = "awaiting_approval", "approve_simulated_response"
            elif case_status in {"detected", "under_review"}:
                next_status, required_action = "awaiting_decision", "record_true_positive_decision"
            elif case_status == "closed" and response_status == "not_required":
                next_status, required_action = "completed", None
            if item.get("case_status") != case_status or item.get("response_status") != response_status or item.get("status") != next_status or item.get("required_action") != required_action:
                item.update({"case_status": case_status, "response_status": response_status, "status": next_status, "required_action": required_action})
                changed = True
        if not changed:
            return run
        completed = sum(1 for item in modules if item.get("status") == "completed")
        failed = sum(1 for item in modules if item.get("status") == "failed")
        updates: Dict[str, Any] = {"modules": modules}
        if completed + failed == len(modules) and len(modules) == len(MODULE_ORDER):
            updates.update({"status": "partial_failure" if failed else "completed", "stage": "completed", "terminal": True, "active_slot": None, "finished_at": _now()})
        return self._update(str(run["run_id"]), updates)

    def _cancelled(self, run_id: str) -> bool:
        run = self._find({"run_id": run_id}) or {}
        return bool(run.get("cancel_requested"))

    def _module_update(self, run_id: str, module: str, **updates):
        run = self._find({"run_id": run_id}) or {}
        modules = copy.deepcopy(run.get("modules") or [])
        target = next(item for item in modules if item.get("module") == module)
        status = updates.pop("status", "running")
        target.update(updates)
        target["status"] = status
        self._update(run_id, {"modules": modules, "stage": module, "status": status})

    def _payloads(self, run_id: str) -> Dict[str, Dict[str, Any]]:
        prefix = f"full-demo-{run_id.lower()}"
        return {
            "phishing": {
                "schema_version": "1.0",
                "import_id": f"{prefix}-phishing",
                "source": "acds-full-demo-phishing",
                "data_scope": "demo",
                "provenance": {"parent_run_id": run_id, "fixture_version": GUIDED_DEMO_FIXTURE_VERSION, "synthetic": "true"},
                "records": [{
                    "source_record_id": f"{prefix}-phishing-record",
                    "event_time": "2026-11-10T12:00:00+00:00",
                    "sender": "security@account-check.test",
                    "subject": "Your account will be suspended",
                    "content": "We detected unusual activity. Verify your identity immediately at https://account-check.test/secure or your account will be suspended. Enter your password to restore access.",
                    "metadata": {"fixture": "guided-phishing-suspicious"},
                }],
            },
            "credential_stuffing": {
                "schema_version": "1.0",
                "import_id": f"{prefix}-credential",
                "source": "acds-full-demo-credential",
                "data_scope": "demo",
                "provenance": {"parent_run_id": run_id, "fixture_version": "credential-rules-1.0", "synthetic": "true"},
                "records": [{
                    "source_record_id": f"{prefix}-credential-{index}",
                    "event_id": f"{prefix}-credential-event-{index}",
                    "event_time": f"2026-11-10T12:0{index // 6}:0{index % 6}+00:00",
                    "account": f"demo-user-{index % 6 + 1}",
                    "source_ip": "198.51.100.25",
                    "login_outcome": "failure",
                } for index in range(12)],
            },
            "ransomware": {
                "schema_version": "1.0",
                "import_id": f"{prefix}-ransomware",
                "source": "acds-full-demo-ransomware",
                "data_scope": "demo",
                "provenance": {"parent_run_id": run_id, "fixture_version": "ransomware-telemetry-1.0", "synthetic": "true"},
                "records": [{
                    "source_record_id": f"{prefix}-ransomware-record",
                    "event_id": f"{prefix}-ransomware-event",
                    "event_time": "2026-11-10T12:00:00+00:00",
                    "host_id": "ACDS-DEMO-HOST",
                    "process_id": "4242",
                    "process_name": "vssadmin.exe",
                    "user": "synthetic-analyst",
                    "command": "vssadmin delete shadows /all /quiet",
                    "behavior": {"shadow_copy_deletion": True, "rapid_rename": True},
                    "observed_evidence": ["Synthetic command description only; no host command executed."],
                }],
            },
            "malware": {
                "schema_version": "1.0",
                "import_id": f"{prefix}-malware",
                "source": "acds-full-demo-malware",
                "data_scope": "demo",
                "provenance": {"parent_run_id": run_id, "fixture_version": "malware-telemetry-1.0", "synthetic": "true"},
                "records": [{
                    "source_record_id": f"{prefix}-malware-record",
                    "event_id": f"{prefix}-malware-event",
                    "event_time": "2026-11-10T12:00:00+00:00",
                    "sample_id": f"{prefix}-malware-sample",
                    "filename": "synthetic-packed-payload.exe",
                    "file_hash": "b" * 64,
                    "file_size": 7340032,
                    "file_type": "pe",
                    "analysis_type": "file_metadata",
                    "metadata": {"entropy": 7.5, "is_packed": True, "suspicious_imports": ["VirtualAlloc", "WriteProcessMemory"]},
                    "behavior": {"network_connection": True, "persistence": True},
                    "observed_evidence": ["Synthetic metadata only; no binary was uploaded or executed."],
                }],
            },
        }

    def _run_module(self, run_id: str, module: str, actor: Dict[str, Any], payload: Dict[str, Any]):
        self._module_update(run_id, module, status="running", stage="import", required_action="run_detection")
        imported, _ = self.investigations.import_batch(
            payload,
            actor,
            event_kind={
                "phishing": "email",
                "credential_stuffing": "credential_login",
                "ransomware": "ransomware_behavior",
                "malware": "malware_metadata",
            }[module],
        )
        record = next((item for item in imported.get("records", []) if item.get("case_id")), None)
        if not record:
            raise RuntimeError("Synthetic fixture did not produce a case")
        case_id = record["case_id"]
        case = self.investigations.get(case_id)
        if not case:
            raise RuntimeError("Persisted case could not be reloaded")
        report_result = self.investigations.generate_report(case_id, actor)
        report = report_result.get("report") or {}
        detection = case.get("detection") or {}
        positive_key = {
            "phishing": "is_phishing",
            "credential_stuffing": "is_credential_stuffing",
            "ransomware": "is_ransomware",
            "malware": "is_malware",
        }[module]
        positive = bool(detection.get(positive_key))
        self._module_update(
            run_id,
            module,
            status="awaiting_decision" if positive else "failed",
            stage="case_persisted",
            case_id=case_id,
            import_id=payload["import_id"],
            report_id=report.get("report_id"),
            case_status=case.get("status"),
            response_status=(case.get("response") or {}).get("status", "not_proposed"),
            detection_mode=detection.get("mode") or "not_assessed",
            required_action="record_true_positive_decision" if positive else "review_detection",
            error=None if positive else "Synthetic fixture was not positively detected; no safe result was invented.",
        )

    def _run(self, run_id: str, actor: Dict[str, Any]):
        try:
            self._update(run_id, {"status": "running", "stage": "starting"})
            for module in MODULE_ORDER:
                if self._cancelled(run_id):
                    self._update(run_id, {"status": "stopped", "stage": "stopped", "terminal": True, "finished_at": _now(), "active_slot": None})
                    return
                try:
                    self._run_module(run_id, module, actor, self._payloads(run_id)[module])
                except Exception as exc:
                    self._module_update(run_id, module, status="failed", stage="failure", error="Module failed; review server diagnostics and retry.", required_action="retry_module")
                self._update(run_id, {"status": "running", "stage": module})
            run = self._find({"run_id": run_id}) or {}
            modules = run.get("modules") or []
            failures = sum(1 for item in modules if item.get("status") == "failed")
            status = "partial_failure" if failures else "awaiting_actions"
            self._update(run_id, {"status": status, "stage": "awaiting_actions", "active_slot": None if status == "partial_failure" else FULL_DEMO_ACTIVE_SLOT})
        except Exception:
            self._update(run_id, {"status": "failed", "stage": "failure", "terminal": True, "finished_at": _now(), "active_slot": None, "error": "Full demo coordinator failed; persisted module results were preserved."})
        finally:
            self._threads.pop(run_id, None)

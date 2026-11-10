"""
Phishing test-run service.

Provides a product-facing batch runner for the Email Phishing module. Unlike the
legacy dashboard demo and the lightweight testing API, this service sends every
sample through the full phishing pipeline and persists operational artifacts.
"""

import inspect
import copy
import uuid
import logging
import threading
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

try:
    from pymongo import ReturnDocument
    from pymongo.errors import DuplicateKeyError
except ImportError:  # pragma: no cover - declared backend dependency
    ReturnDocument = None
    DuplicateKeyError = type("DuplicateKeyError", (Exception,), {})

try:
    from agents.orchestrator_agent import get_orchestrator_agent
    from services.incident_report_generator import get_incident_report_generator
    from services.phishing_dataset import DATASET_SOURCE, get_phishing_dataset_loader
    from services.phishing_evaluation import (
        evaluate_phishing_prediction,
        summarize_phishing_evaluations,
    )
    from services.phishing_lifecycle import build_phishing_lifecycle_trace
    from services.phishing_repository import get_phishing_repository
except ImportError:
    try:
        from backend.agents.orchestrator_agent import get_orchestrator_agent
        from backend.services.incident_report_generator import get_incident_report_generator
        from backend.services.phishing_dataset import DATASET_SOURCE, get_phishing_dataset_loader
        from backend.services.phishing_evaluation import (
            evaluate_phishing_prediction,
            summarize_phishing_evaluations,
        )
        from backend.services.phishing_lifecycle import build_phishing_lifecycle_trace
        from backend.services.phishing_repository import get_phishing_repository
    except ImportError:
        get_orchestrator_agent = None
        get_incident_report_generator = None
        DATASET_SOURCE = "phishing_test_dataset"
        get_phishing_dataset_loader = None
        evaluate_phishing_prediction = None
        summarize_phishing_evaluations = None
        build_phishing_lifecycle_trace = None
        get_phishing_repository = None


logger = logging.getLogger(__name__)

try:
    from services.phishing_investigation_service import actor_record, get_phishing_investigation_service, json_safe
except ImportError:
    from backend.services.phishing_investigation_service import actor_record, get_phishing_investigation_service, json_safe

GUIDED_DEMO_COLLECTION = "phishing_demo_runs"
GUIDED_DEMO_SCHEMA_VERSION = "1.0"
GUIDED_DEMO_FIXTURE_VERSION = "1.0"
GUIDED_DEMO_ACTIVE_STATUSES = {"queued", "feeding_events", "awaiting_decision", "awaiting_approval", "simulated_response", "reporting", "stopping"}
GUIDED_DEMO_TERMINAL_STATUSES = {"completed", "failed", "stopped", "interrupted", "timed_out", "rejected"}
GUIDED_DEMO_STALE_SECONDS = 30
GUIDED_DEMO_FIXTURES = [
    {
        "fixture_id": "SYN-ACCOUNT-LEG-001",
        "event_time": "2026-11-09T12:00:00+00:00",
        "sender": "account-notice@acme.test",
        "subject": "Synthetic account activity summary",
        "content": "Your synthetic account activity summary is available in the internal portal. Open the portal using your usual bookmark or contact the help desk if anything looks unfamiliar.",
    },
    {
        "fixture_id": "SYN-ACCOUNT-PHI-001",
        "event_time": "2026-11-09T12:01:00+00:00",
        "sender": "security@account-check.test",
        "subject": "Your account will be suspended",
        "content": "We detected unusual activity. Verify your identity immediately at https://account-check.test/secure or your account will be suspended. Enter your password to restore access.",
    },
]


class PhishingTestRunBusyError(RuntimeError):
    """Raised when a phishing test run is already active in this process."""


class PhishingTestRunService:
    """Runs phishing module test batches through the full production pipeline."""

    def __init__(self) -> None:
        self.dataset_loader = get_phishing_dataset_loader() if get_phishing_dataset_loader else None
        self.repository = get_phishing_repository() if get_phishing_repository else None
        self._run_lock = threading.Lock()
        self._active_run: Optional[Dict[str, Any]] = None
        self._last_run: Optional[Dict[str, Any]] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._queued_run: Optional[Dict[str, Any]] = None
        self._run_events: Dict[str, List[Dict[str, Any]]] = {}
        self._event_sequences: Dict[str, int] = {}

    def start_test_batch(self, **kwargs) -> Dict[str, Any]:
        """Start one bounded background run and return immediately."""
        if (self._worker_thread and self._worker_thread.is_alive()) or self._active_run or self._run_lock.locked():
            raise PhishingTestRunBusyError("A phishing test run is already in progress")
        run_id = kwargs.pop("run_id", None) or f"PHISH-{uuid.uuid4().hex[:8].upper()}"
        self._queued_run = {
            "session_id": run_id,
            "run_id": run_id,
            "status": "queued",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "scenario_id": kwargs.get("scenario_id"),
            "scenario_version": kwargs.get("scenario_version") if kwargs.get("scenario_id") else None,
        }

        def worker():
            try:
                self.run_test_batch(run_id=run_id, **kwargs)
            except Exception:
                logger.exception("Background phishing test run failed")
            finally:
                self._queued_run = None

        self._worker_thread = threading.Thread(target=worker, name=f"phishing-run-{run_id}", daemon=True)
        self._worker_thread.start()
        return {"success": True, "accepted": True, "run_id": run_id, "status": "queued"}

    def get_run_status(self, run_id: Optional[str] = None) -> Dict[str, Any]:
        status = self.get_operational_status()
        active_state = status.get("active_run") or {}
        last_state = status.get("last_run") or {}
        target = run_id or active_state.get("session_id") or last_state.get("session_id")
        if not target:
            return {"run_id": None, "status": "idle", "terminal": True, "events": []}
        events = self.get_run_events(target)
        active = active_state if active_state.get("session_id") == target else None
        last = last_state if last_state.get("session_id") == target else None
        queued = self._queued_run if self._queued_run and self._queued_run.get("session_id") == target else None
        if queued and not active and not last:
            run_status = "queued"
            terminal = False
        elif active:
            run_status = active.get("status", "running")
            terminal = run_status in {"completed", "failed", "partial_failure", "interrupted"}
        elif last:
            run_status = last.get("status", "unknown")
            terminal = True
        else:
            terminal_run = None
            if self.repository:
                try:
                    logs = self.repository.list_activity_logs(limit=1000).records
                    terminal_run = next((item for item in reversed(logs) if item.get("run_id") == target and item.get("event") in {"phishing_test_run_completed", "phishing_test_run_failed"}), None)
                except Exception:
                    terminal_run = None
            run_status = ("failed" if terminal_run.get("event") == "phishing_test_run_failed" else terminal_run.get("run_status", "completed")) if terminal_run else "interrupted"
            terminal = True
        return {
            "run_id": target,
            "status": run_status,
            "terminal": terminal,
            "active": bool(active),
            "scenario_id": (active or last or queued or {}).get("scenario_id"),
            "scenario_version": (active or last or queued or {}).get("scenario_version"),
            "current_sample_id": (active or {}).get("current_sample_id"),
            "current_stage": (active or {}).get("current_stage"),
            "events": events,
            "summary": (last or {}).get("summary"),
        }

    def get_run_events(self, run_id: str) -> List[Dict[str, Any]]:
        events = list(self._run_events.get(run_id, []))
        if len(events) < 1 and self.repository:
            try:
                events = self.repository.list_run_events(run_id, limit=500)
            except Exception:
                events = []
        return sorted(events, key=lambda item: (item.get("sequence", 0), item.get("timestamp", "")))

    def _record_stage_event(
        self,
        run_id: str,
        sample_id: str,
        event: Dict[str, Any],
    ) -> Dict[str, Any]:
        sequence = self._event_sequences.get(run_id, 0) + 1
        self._event_sequences[run_id] = sequence
        record = {
            "event": "phishing_stage_event",
            "event_id": f"PHE-{uuid.uuid4().hex[:12].upper()}",
            "run_id": run_id,
            "session_id": run_id,
            "sample_id": sample_id,
            "sequence": sequence,
            "stage": event.get("stage", "unknown"),
            "status": event.get("status", "unknown"),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "duration_ms": event.get("duration_ms") if event.get("duration_ms") is not None else (0 if event.get("status") in {"completed", "failed", "skipped"} else None),
            "execution_mode": event.get("execution_mode"),
            "summary": str(event.get("summary") or "")[:300],
        }
        if event.get("error"):
            record["error"] = str(event["error"])[:300]
        self._run_events.setdefault(run_id, []).append(record)
        self._run_events[run_id] = self._run_events[run_id][-500:]
        if self.repository:
            self.repository.save_activity_log(record)
        return record

    def run_test_batch(
        self,
        count: int = 5,
        include_legitimate: bool = True,
        seed: Optional[int] = None,
        scenario_id: Optional[str] = None,
        scenario_version: str = "1.0",
        run_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not self._run_lock.acquire(blocking=False):
            raise PhishingTestRunBusyError("A phishing test run is already in progress")

        if count < 1:
            self._run_lock.release()
            raise ValueError("count must be at least 1")
        if count > 50:
            self._run_lock.release()
            raise ValueError("count cannot exceed 50")
        if get_orchestrator_agent is None:
            self._run_lock.release()
            raise RuntimeError("Orchestrator service is not available")
        if self.dataset_loader is None:
            self._run_lock.release()
            raise RuntimeError("Phishing dataset loader is not available")

        session_id = run_id or f"PHISH-{uuid.uuid4().hex[:8].upper()}"
        started_at = datetime.now(timezone.utc)
        started_monotonic = time.monotonic()
        self._active_run = {
            "session_id": session_id,
            "status": "running",
            "started_at": started_at.isoformat(),
            "samples_requested": count,
            "include_legitimate": include_legitimate,
            "seed": seed,
            "scenario_id": scenario_id,
            "scenario_version": scenario_version if scenario_id else None,
            "current_sample_id": None,
            "current_stage": None,
        }

        try:
            dataset_selection = (
                self.dataset_loader.select_scenario(scenario_id, scenario_version)
                if scenario_id
                else self.dataset_loader.select_samples(
                    count=count,
                    include_legitimate=include_legitimate,
                    seed=seed,
                )
            )
            samples = list(dataset_selection.samples or [])
            dataset_metadata = dataset_selection.metadata or {}
            if not samples:
                raise ValueError("No phishing dataset samples are available for this test run")

            results = []
            self._active_run.update(
                {
                    "samples_selected": len(samples),
                    "dataset_source": dataset_metadata.get("source", DATASET_SOURCE),
                    "scenario_id": dataset_metadata.get("scenario_id"),
                    "scenario_version": dataset_metadata.get("scenario_version"),
                }
            )
            for sample in samples:
                sample["_scenario_id"] = dataset_metadata.get("scenario_id")
                sample["_scenario_version"] = dataset_metadata.get("scenario_version")

            self._log_activity(
                {
                    "event": "phishing_test_run_started",
                    "action_type": "test_run_started",
                    "module": "phishing",
                    "session_id": session_id,
                    "run_id": session_id,
                    "scenario_id": dataset_metadata.get("scenario_id"),
                    "scenario_version": dataset_metadata.get("scenario_version"),
                    "run_status": "running",
                    "samples_requested": count,
                    "samples_selected": len(samples),
                    "include_legitimate": include_legitimate,
                    "seed": seed,
                    "dataset": dataset_metadata,
                    "timestamp": started_at,
                }
            )

            sample_total = len(samples)
            for index, sample in enumerate(samples, start=1):
                self._active_run.update({"current_sample_id": f"{session_id}-{index:03d}", "current_stage": "starting"})
                results.append(self._process_sample(sample, session_id, index, sample_total))

            completed_at = datetime.now(timezone.utc)
            duration_ms = self._duration_ms(started_monotonic)
            phishing_detected = sum(1 for item in results if item.get("is_phishing"))
            failed = sum(1 for item in results if not item.get("success"))
            run_status = self._run_status(total=len(results), failed=failed)
            evaluation_summary = self._summarize_evaluation(results)

            summary = {
                "session_id": session_id,
                "status": run_status,
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "duration_ms": duration_ms,
                "total_scanned": len(results),
                "samples_requested": len(samples),
                "phishing_detected": phishing_detected,
                "safe_detected": max(0, len(results) - phishing_detected - failed),
                "failed": failed,
                "dataset_source": dataset_metadata.get("source", DATASET_SOURCE),
                "dataset": dataset_metadata,
                "evaluation": evaluation_summary,
                "accuracy": evaluation_summary.get("accuracy", 0),
                "precision": evaluation_summary.get("precision", 0),
                "recall": evaluation_summary.get("recall", 0),
                "f1_score": evaluation_summary.get("f1_score", 0),
                "confusion_matrix": evaluation_summary.get("confusion_matrix", {}),
                "persistence": {
                    "scans_stored": sum(1 for item in results if item.get("scan_id")),
                    "threats_stored": sum(1 for item in results if item.get("threat_id")),
                    "reports_generated": sum(1 for item in results if item.get("report_id")),
                },
                "run_id": session_id,
                "scenario_id": dataset_metadata.get("scenario_id"),
                "scenario_version": dataset_metadata.get("scenario_version"),
                "counts": {
                    "completed": len(results) - failed,
                    "failed": failed,
                    "flagged": phishing_detected,
                    "safe": max(0, len(results) - phishing_detected - failed),
                    "reports": sum(1 for item in results if item.get("report_id")),
                },
            }

            self._log_activity(
                {
                    "event": "phishing_test_run_completed",
                    "action_type": "test_run_completed",
                    "module": "phishing",
                    "session_id": session_id,
                    "run_id": session_id,
                    "scenario_id": dataset_metadata.get("scenario_id"),
                    "scenario_version": dataset_metadata.get("scenario_version"),
                    "run_status": run_status,
                    "duration_ms": duration_ms,
                    "samples_processed": len(results),
                    "phishing_detected": phishing_detected,
                    "failed": failed,
                    "dataset": dataset_metadata,
                    "accuracy": evaluation_summary.get("accuracy"),
                    "precision": evaluation_summary.get("precision"),
                    "recall": evaluation_summary.get("recall"),
                    "f1_score": evaluation_summary.get("f1_score"),
                    "confusion_matrix": evaluation_summary.get("confusion_matrix", {}),
                    "timestamp": completed_at,
                }
            )

            response = {
                "success": run_status != "failed",
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": dataset_metadata.get("scenario_id"),
                "scenario_version": dataset_metadata.get("scenario_version"),
                "status": run_status,
                "summary": summary,
                "results": results,
            }
            self._last_run = {
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": scenario_id,
                "scenario_version": scenario_version if scenario_id else None,
                "status": run_status,
                "started_at": started_at.isoformat(),
                "completed_at": completed_at.isoformat(),
                "duration_ms": duration_ms,
                "samples_processed": len(results),
                "failed": failed,
                "summary": summary,
            }
            return response
        except Exception as exc:
            failed_at = datetime.now(timezone.utc)
            duration_ms = self._duration_ms(started_monotonic)
            error_message = self._safe_error_message(exc)
            self._last_run = {
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": scenario_id,
                "scenario_version": scenario_version if scenario_id else None,
                "status": "failed",
                "started_at": started_at.isoformat(),
                "completed_at": failed_at.isoformat(),
                "duration_ms": duration_ms,
                "error_type": exc.__class__.__name__,
                "error": error_message,
            }
            self._log_activity(
                {
                    "event": "phishing_test_run_failed",
                    "action_type": "test_run_failed",
                    "module": "phishing",
                    "session_id": session_id,
                    "run_status": "failed",
                    "duration_ms": duration_ms,
                    "error_type": exc.__class__.__name__,
                    "error": error_message,
                    "run_id": session_id,
                    "scenario_id": scenario_id,
                    "scenario_version": scenario_version if scenario_id else None,
                    "timestamp": failed_at,
                }
            )
            logger.exception("Phishing test run failed: %s", error_message)
            raise
        finally:
            self._active_run = None
            self._run_lock.release()

    def get_dataset_metadata(self) -> Dict[str, Any]:
        if self.dataset_loader is None:
            return {
                "source": "unavailable",
                "total_records": 0,
                "warnings": ["Phishing dataset loader is not available."],
            }
        return self.dataset_loader.get_dataset_metadata()

    def get_scenario_catalog(self) -> List[Dict[str, Any]]:
        if self.dataset_loader is None:
            return []
        return self.dataset_loader.get_scenario_catalog()

    def get_operational_status(self) -> Dict[str, Any]:
        return {
            "available": self.dataset_loader is not None and get_orchestrator_agent is not None,
            "repository_available": self.repository is not None,
            "dataset_available": self.dataset_loader is not None,
            "orchestrator_available": get_orchestrator_agent is not None,
            "active_run": self._active_run,
            "last_run": self._last_run,
        }

    def _process_sample(
        self,
        sample: Dict[str, Any],
        session_id: str,
        sample_index: int,
        sample_total: int,
    ) -> Dict[str, Any]:
        email_id = f"{session_id}-{sample_index:03d}"
        full_content = self._build_email_content(sample)
        sample_started_at = datetime.now(timezone.utc)
        sample_started_monotonic = time.monotonic()

        try:
            orchestrator = get_orchestrator_agent()

            def stage_event(event):
                self._active_run.update({
                    "current_sample_id": email_id,
                    "current_stage": event.get("stage"),
                })
                try:
                    self._record_stage_event(session_id, email_id, event)
                except Exception as exc:
                    logger.warning("Unable to persist phishing stage event: %s", str(exc)[:200])

            process_email = orchestrator.process_email
            try:
                process_parameters = inspect.signature(process_email).parameters
                supports_events = (
                    "event_callback" in process_parameters
                    or any(
                        parameter.kind is inspect.Parameter.VAR_KEYWORD
                        for parameter in process_parameters.values()
                    )
                )
            except (TypeError, ValueError):
                supports_events = True
            if supports_events:
                pipeline_result = process_email(
                    full_content,
                    email_id,
                    event_callback=stage_event,
                )
            else:
                # Preserve compatibility with existing synchronous clients and
                # test doubles that implement the original two-argument API.
                pipeline_result = process_email(full_content, email_id)
            if pipeline_result.get("status") in {"error", "failed"}:
                raise RuntimeError("Phishing pipeline failed; sample was not completed")
            sample_completed_at = datetime.now(timezone.utc)
            sample_duration_ms = self._duration_ms(sample_started_monotonic)
            detection = pipeline_result.get("pipeline_results", {}).get("detection", {})
            explainability = pipeline_result.get("pipeline_results", {}).get("explainability", {})
            response = pipeline_result.get("pipeline_results", {}).get("response", {})
            if (not isinstance(detection.get("is_phishing"), bool)
                    or any(stage.get("status") in {"error", "failed"}
                           for stage in (detection, explainability, response))):
                raise RuntimeError("Phishing pipeline returned an invalid or failed assessment")

            is_phishing = bool(detection.get("is_phishing", False))
            confidence = self._confidence_percent(detection.get("confidence", 0))
            severity = pipeline_result.get("severity", detection.get("severity", "LOW"))
            actions_taken = response.get("actions_executed", []) or []
            evaluation = self._evaluate_sample(
                expected_label=sample.get("expected_label"),
                predicted_is_phishing=is_phishing,
                confidence=confidence,
            )
            lifecycle_trace = self._build_lifecycle_trace(
                pipeline_result=pipeline_result,
                is_phishing=is_phishing,
                actions_taken=actions_taken,
            )

            scan_id = self._store_email_scan(
                sample=sample,
                session_id=session_id,
                email_id=email_id,
                sample_index=sample_index,
                sample_total=sample_total,
                pipeline_result=pipeline_result,
                is_phishing=is_phishing,
                confidence=confidence,
                severity=severity,
                lifecycle_trace=lifecycle_trace,
                evaluation=evaluation,
                sample_started_at=sample_started_at,
                sample_completed_at=sample_completed_at,
                sample_duration_ms=sample_duration_ms,
            )

            threat_id = None
            report_id = None
            if is_phishing:
                report_started = time.monotonic()
                stage_event({"stage": "report", "status": "started", "summary": "Report generation started"})
                threat_id = self._store_threat(
                    sample=sample,
                    session_id=session_id,
                    scan_id=scan_id,
                    sample_index=sample_index,
                    sample_total=sample_total,
                    pipeline_result=pipeline_result,
                    confidence=confidence,
                    severity=severity,
                    actions_taken=actions_taken,
                    lifecycle_trace=lifecycle_trace,
                    evaluation=evaluation,
                )
                report_id = self._generate_report(
                    sample=sample,
                    session_id=session_id,
                    threat_id=threat_id or pipeline_result.get("incident_id"),
                    pipeline_result=pipeline_result,
                    confidence=confidence,
                    severity=severity,
                    actions_taken=actions_taken,
                )
                if report_id:
                    stage_event({"stage": "report", "status": "completed", "duration_ms": max(0, int((time.monotonic() - report_started) * 1000)), "summary": "Incident report generated"})
                else:
                    stage_event({"stage": "report", "status": "failed", "duration_ms": max(0, int((time.monotonic() - report_started) * 1000)), "summary": "Incident report was not generated", "error": "Report generation unavailable"})
                lifecycle_trace = self._build_lifecycle_trace(
                    pipeline_result=pipeline_result,
                    is_phishing=is_phishing,
                    actions_taken=actions_taken,
                    report_id=report_id,
                )
                self._attach_detection_artifacts(
                    scan_id,
                    threat_id,
                    report_id,
                    lifecycle_trace=lifecycle_trace,
                )
            else:
                stage_event({"stage": "report", "status": "skipped", "summary": "No report required for a safe email"})

            self._write_sample_logs(
                sample=sample,
                session_id=session_id,
                scan_id=scan_id,
                threat_id=threat_id,
                sample_index=sample_index,
                sample_total=sample_total,
                is_phishing=is_phishing,
                confidence=confidence,
                severity=severity,
                actions_taken=actions_taken,
                lifecycle_trace=lifecycle_trace,
                report_id=report_id,
                evaluation=evaluation,
                sample_duration_ms=sample_duration_ms,
            )

            return {
                "success": True,
                "pipeline_status": "completed",
                "sample_id": email_id,
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                "sample_index": sample_index,
                "sample_total": sample_total,
                "scan_id": scan_id,
                "threat_id": threat_id,
                "incident_id": pipeline_result.get("incident_id"),
                "report_id": report_id,
                "sender": sample.get("sender"),
                "subject": sample.get("subject"),
                "dataset_record_id": sample.get("dataset_record_id"),
                "data_source": sample.get("source", DATASET_SOURCE),
                "dataset_row_number": sample.get("row_number"),
                "expected_label": sample.get("expected_label"),
                "predicted_label": evaluation.get("predicted_label"),
                "expected_is_phishing": evaluation.get("expected_is_phishing"),
                "correct": evaluation.get("correct"),
                "evaluation_outcome": evaluation.get("outcome"),
                "evaluation": evaluation,
                "is_phishing": is_phishing,
                "confidence": confidence,
                "severity": severity,
                "started_at": sample_started_at.isoformat(),
                "completed_at": sample_completed_at.isoformat(),
                "duration_ms": sample_duration_ms,
                "actions_taken": actions_taken,
                "action_records": response.get("action_records") or response.get("response_actions") or [],
                "lifecycle_state": lifecycle_trace.get("state"),
                "lifecycle_trace": lifecycle_trace,
                "response_summary": lifecycle_trace.get("response_summary"),
                "explanation": explainability.get("explanation"),
                "evidence": explainability.get("evidence", []),
                "pipeline_results": pipeline_result.get("pipeline_results", {}),
            }
        except Exception as exc:
            self._log_activity(
                {
                    "event": "phishing_test_sample_failed",
                    "action_type": "sample_failed",
                    "module": "phishing",
                    "session_id": session_id,
                    "sample_id": email_id,
                    "sample_index": sample_index,
                    "sample_total": sample_total,
                    "run_status": "sample_failed",
                    "duration_ms": self._duration_ms(sample_started_monotonic),
                    "email_subject": sample.get("subject"),
                    "sender": sample.get("sender"),
                    "error_type": exc.__class__.__name__,
                    "error": self._safe_error_message(exc),
                    "timestamp": datetime.now(timezone.utc),
                }
            )
            return {
                "success": False,
                "pipeline_status": "failed",
                "sample_id": email_id,
                "sample_index": sample_index,
                "sample_total": sample_total,
                "sender": sample.get("sender"),
                "subject": sample.get("subject"),
                "expected_label": sample.get("expected_label"),
                "error_type": exc.__class__.__name__,
                "error": self._safe_error_message(exc),
            }

    def _build_email_content(self, sample: Dict[str, Any]) -> str:
        return (
            f"From: {sample.get('sender', 'unknown')}\n"
            f"Subject: {sample.get('subject', 'No Subject')}\n\n"
            f"{sample.get('content', '')}"
        )

    def _store_email_scan(
        self,
        sample: Dict[str, Any],
        session_id: str,
        email_id: str,
        sample_index: int,
        sample_total: int,
        pipeline_result: Dict[str, Any],
        is_phishing: bool,
        confidence: float,
        severity: str,
        lifecycle_trace: Dict[str, Any],
        evaluation: Dict[str, Any],
        sample_started_at: datetime,
        sample_completed_at: datetime,
        sample_duration_ms: int,
    ) -> Optional[str]:
        scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
        explainability = pipeline_result.get("pipeline_results", {}).get("explainability", {})
        scan_doc = {
            "scan_id": scan_id,
            "run_id": session_id,
            "scenario_id": sample.get("_scenario_id"),
            "scenario_version": sample.get("_scenario_version"),
            "email_id": email_id,
            "session_id": session_id,
            "sample_index": sample_index,
            "sample_total": sample_total,
            "module": "phishing",
            "email_subject": sample.get("subject", "No Subject"),
            "email_sender": sample.get("sender", "Unknown"),
            "email_recipient": sample.get("recipient"),
            "email_content": sample.get("content", "")[:500],
            "is_phishing": is_phishing,
            "confidence": confidence,
            "risk_level": severity if is_phishing else "SAFE",
            "indicators": explainability.get("iocs", {}),
            "evidence": explainability.get("evidence", []),
            "data_source": sample.get("source", DATASET_SOURCE),
            "expected_label": sample.get("expected_label"),
            "predicted_label": evaluation.get("predicted_label"),
            "expected_is_phishing": evaluation.get("expected_is_phishing"),
            "predicted_is_phishing": evaluation.get("predicted_is_phishing"),
            "correct": evaluation.get("correct"),
            "evaluation_outcome": evaluation.get("outcome"),
            "evaluation": evaluation,
            "incident_id": pipeline_result.get("incident_id"),
            "lifecycle_state": lifecycle_trace.get("state"),
            "lifecycle_trace": lifecycle_trace,
            "response_actions": lifecycle_trace.get("actions", []),
            "action_records": lifecycle_trace.get("action_records", []),
            "response_summary": lifecycle_trace.get("response_summary"),
            "response_details": lifecycle_trace.get("response_details", {}),
            "report_status": lifecycle_trace.get("report_status"),
            "processing_time_ms": pipeline_result.get("processing_time_ms", 0),
            "sample_duration_ms": sample_duration_ms,
            "pipeline_status": "completed",
            "model_version": "2.0.0",
            "started_at": sample_started_at,
            "completed_at": sample_completed_at,
            "scanned_at": sample_completed_at,
        }
        if self.repository:
            self.repository.save_scan(scan_doc)
        return scan_id

    def _store_threat(
        self,
        sample: Dict[str, Any],
        session_id: str,
        scan_id: Optional[str],
        sample_index: int,
        sample_total: int,
        pipeline_result: Dict[str, Any],
        confidence: float,
        severity: str,
        actions_taken: List[str],
        lifecycle_trace: Dict[str, Any],
        evaluation: Dict[str, Any],
    ) -> Optional[str]:
        threat_id = f"THR-{uuid.uuid4().hex[:8].upper()}"
        detection = pipeline_result.get("pipeline_results", {}).get("detection", {})
        explainability = pipeline_result.get("pipeline_results", {}).get("explainability", {})
        now = datetime.now(timezone.utc)
        threat_doc = {
            "threat_id": threat_id,
            "incident_id": pipeline_result.get("incident_id"),
            "scan_id": scan_id,
            "session_id": session_id,
            "sample_index": sample_index,
            "sample_total": sample_total,
            "module": "phishing",
            "threat_type": "Phishing",
            "type": "Phishing",
            "severity": severity,
            "status": "resolved" if actions_taken else "active",
            "confidence": confidence,
            "risk_score": pipeline_result.get("risk_score", detection.get("risk_score", 0)),
            "email_subject": sample.get("subject", "No Subject"),
            "email_sender": sample.get("sender", "Unknown"),
            "email_recipient": sample.get("recipient"),
            "email_content_preview": sample.get("content", "")[:200],
            "indicators": explainability.get("iocs", {}),
            "evidence": explainability.get("evidence", []),
            "risk_factors": detection.get("risk_factors", []),
            "actions_taken": actions_taken,
            "run_id": session_id,
            "scenario_id": sample.get("_scenario_id"),
            "scenario_version": sample.get("_scenario_version"),
            "action_taken": actions_taken[0] if actions_taken else None,
            "response_actions": lifecycle_trace.get("actions", []),
            "action_records": lifecycle_trace.get("action_records", []),
            "response_summary": lifecycle_trace.get("response_summary"),
            "response_details": lifecycle_trace.get("response_details", {}),
            "lifecycle_state": lifecycle_trace.get("state"),
            "lifecycle_trace": lifecycle_trace,
            "report_status": lifecycle_trace.get("report_status"),
            "pipeline_status": "completed",
            "detected_at": now,
            "updated_at": now,
            "resolved_at": now if actions_taken else None,
            "data_source": sample.get("source", DATASET_SOURCE),
            "expected_label": sample.get("expected_label"),
            "predicted_label": evaluation.get("predicted_label"),
            "expected_is_phishing": evaluation.get("expected_is_phishing"),
            "predicted_is_phishing": evaluation.get("predicted_is_phishing"),
            "correct": evaluation.get("correct"),
            "evaluation_outcome": evaluation.get("outcome"),
            "evaluation": evaluation,
        }
        if self.repository:
            self.repository.save_threat(threat_doc)
        return threat_id

    def _generate_report(
        self,
        sample: Dict[str, Any],
        session_id: str,
        threat_id: Optional[str],
        pipeline_result: Dict[str, Any],
        confidence: float,
        severity: str,
        actions_taken: List[str],
    ) -> Optional[str]:
        if get_incident_report_generator is None:
            return None

        try:
            report_generator = get_incident_report_generator()
            report = report_generator.generate_incident_report(
                threat_data={
                    "threat_id": threat_id,
                    "type": "Phishing",
                    "severity": severity,
                    "confidence": confidence,
                    "email_subject": sample.get("subject", "No Subject"),
                    "email_sender": sample.get("sender", "Unknown"),
                    "email_preview": sample.get("content", "")[:500],
                    "status": "resolved" if actions_taken else "active",
                    "run_id": session_id,
                    "scenario_id": sample.get("_scenario_id"),
                    "scenario_version": sample.get("_scenario_version"),
                    "actions_taken": actions_taken,
                },
                pipeline_results=pipeline_result.get("pipeline_results", {}),
            )
            return report.report_id if report else None
        except Exception as exc:
            print(f"Warning: Incident report generation failed: {exc}")
            return None

    def _attach_detection_artifacts(
        self,
        scan_id: Optional[str],
        threat_id: Optional[str],
        report_id: Optional[str],
        lifecycle_trace: Optional[Dict[str, Any]] = None,
    ) -> None:
        updates = {}
        if threat_id:
            updates["threat_id"] = threat_id
        if report_id:
            updates["report_id"] = report_id
        if lifecycle_trace:
            updates.update(self._lifecycle_update_fields(lifecycle_trace))

        if not updates:
            return

        if scan_id:
            if self.repository:
                self.repository.update_scan(scan_id, updates)

        if threat_id and report_id:
            if self.repository:
                self.repository.update_threat(threat_id, updates)

    def _write_sample_logs(
        self,
        sample: Dict[str, Any],
        session_id: str,
        scan_id: Optional[str],
        threat_id: Optional[str],
        sample_index: int,
        sample_total: int,
        is_phishing: bool,
        confidence: float,
        severity: str,
        actions_taken: List[str],
        lifecycle_trace: Dict[str, Any],
        report_id: Optional[str],
        evaluation: Dict[str, Any],
        sample_duration_ms: int,
    ) -> None:
        self._log_activity(
            {
                "event": "email_scanned",
                "action_type": "email_processed",
                "module": "phishing",
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                "scan_id": scan_id,
                "sample_index": sample_index,
                "sample_total": sample_total,
                "pipeline_status": "completed",
                "duration_ms": sample_duration_ms,
                "email_subject": sample.get("subject", "No Subject"),
                "sender": sample.get("sender", "Unknown"),
                "is_phishing": is_phishing,
                "is_threat": is_phishing,
                "confidence": confidence,
                "severity": severity,
                "lifecycle_state": lifecycle_trace.get("state"),
                "report_status": lifecycle_trace.get("report_status"),
                "expected": sample.get("expected_label"),
                "expected_label": evaluation.get("expected_label"),
                "predicted_label": evaluation.get("predicted_label"),
                "correct": evaluation.get("correct"),
                "evaluation_outcome": evaluation.get("outcome"),
                "data_source": sample.get("source", "builtin"),
                "timestamp": datetime.now(timezone.utc),
            }
        )

        if not is_phishing:
            return

        self._log_activity(
            {
                "event": "threat_detected",
                "action_type": "threat_detected",
                "module": "phishing",
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                "scan_id": scan_id,
                "threat_id": threat_id,
                "sample_index": sample_index,
                "sample_total": sample_total,
                "pipeline_status": "completed",
                "duration_ms": sample_duration_ms,
                "email_subject": sample.get("subject", "No Subject"),
                "sender": sample.get("sender", "Unknown"),
                "is_phishing": True,
                "is_threat": True,
                "confidence": confidence,
                "severity": severity,
                "actions": actions_taken,
                "lifecycle_state": lifecycle_trace.get("state"),
                "report_status": lifecycle_trace.get("report_status"),
                "expected_label": evaluation.get("expected_label"),
                "predicted_label": evaluation.get("predicted_label"),
                "correct": evaluation.get("correct"),
                "evaluation_outcome": evaluation.get("outcome"),
                "timestamp": datetime.now(timezone.utc),
            }
        )

        if actions_taken:
            self._log_activity(
                {
                "event": "threat_resolved",
                    "action_type": "threat_resolved",
                    "module": "phishing",
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                    "scan_id": scan_id,
                    "threat_id": threat_id,
                    "sample_index": sample_index,
                    "sample_total": sample_total,
                    "pipeline_status": "completed",
                    "duration_ms": sample_duration_ms,
                    "email_subject": sample.get("subject", "No Subject"),
                    "sender": sample.get("sender", "Unknown"),
                    "is_phishing": True,
                    "is_threat": True,
                    "confidence": confidence,
                    "severity": severity,
                    "resolution": "automated_response",
                    "actions": actions_taken,
                    "lifecycle_state": lifecycle_trace.get("state"),
                    "report_status": lifecycle_trace.get("report_status"),
                    "report_id": report_id,
                    "expected_label": evaluation.get("expected_label"),
                    "predicted_label": evaluation.get("predicted_label"),
                    "correct": evaluation.get("correct"),
                    "evaluation_outcome": evaluation.get("outcome"),
                    "timestamp": datetime.now(timezone.utc),
                }
            )

        if report_id:
            self._log_activity(
                {
                "event": "incident_report_generated",
                    "action_type": "report_generated",
                    "module": "phishing",
                "session_id": session_id,
                "run_id": session_id,
                "scenario_id": sample.get("_scenario_id"),
                "scenario_version": sample.get("_scenario_version"),
                    "scan_id": scan_id,
                    "threat_id": threat_id,
                    "report_id": report_id,
                    "sample_index": sample_index,
                    "sample_total": sample_total,
                    "pipeline_status": "completed",
                    "duration_ms": sample_duration_ms,
                    "email_subject": sample.get("subject", "No Subject"),
                    "sender": sample.get("sender", "Unknown"),
                    "is_phishing": True,
                    "is_threat": True,
                    "confidence": confidence,
                    "severity": severity,
                    "lifecycle_state": lifecycle_trace.get("state"),
                    "report_status": lifecycle_trace.get("report_status"),
                    "expected_label": evaluation.get("expected_label"),
                    "predicted_label": evaluation.get("predicted_label"),
                    "correct": evaluation.get("correct"),
                    "evaluation_outcome": evaluation.get("outcome"),
                    "timestamp": datetime.now(timezone.utc),
                }
            )

    def _log_activity(self, log_data: Dict[str, Any]) -> None:
        log_data.setdefault("id", f"ACT-{uuid.uuid4().hex[:12].upper()}")
        log_data.setdefault("timestamp", datetime.now(timezone.utc))
        log_data["created_at"] = datetime.now(timezone.utc)
        if self.repository:
            self.repository.save_activity_log(log_data)

    def _build_lifecycle_trace(
        self,
        pipeline_result: Dict[str, Any],
        is_phishing: bool,
        actions_taken: List[str],
        report_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if build_phishing_lifecycle_trace is None:
            return {
                "state": pipeline_result.get("lifecycle_state", "reported" if report_id else "resolved"),
                "report_status": "generated" if report_id else ("pending" if is_phishing else "not_required"),
                "actions": actions_taken,
                "response_summary": "Lifecycle helper unavailable",
                "response_details": {},
                "stages": [],
            }
        return build_phishing_lifecycle_trace(
            pipeline_result,
            is_phishing=is_phishing,
            actions_taken=actions_taken,
            report_id=report_id,
        )

    def _lifecycle_update_fields(self, lifecycle_trace: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "lifecycle_state": lifecycle_trace.get("state"),
            "lifecycle_trace": lifecycle_trace,
            "response_actions": lifecycle_trace.get("actions", []),
            "response_summary": lifecycle_trace.get("response_summary"),
            "response_details": lifecycle_trace.get("response_details", {}),
            "report_status": lifecycle_trace.get("report_status"),
        }

    def _evaluate_sample(
        self,
        expected_label: Optional[str],
        predicted_is_phishing: bool,
        confidence: float,
    ) -> Dict[str, Any]:
        if evaluate_phishing_prediction is None:
            expected = str(expected_label or "legitimate").lower()
            expected_is_phishing = expected == "phishing"
            return {
                "expected_label": expected,
                "expected_is_phishing": expected_is_phishing,
                "predicted_label": "phishing" if predicted_is_phishing else "legitimate",
                "predicted_is_phishing": predicted_is_phishing,
                "correct": expected_is_phishing == predicted_is_phishing,
                "outcome": "unknown",
                "confidence": confidence,
            }
        return evaluate_phishing_prediction(expected_label, predicted_is_phishing, confidence)

    def _summarize_evaluation(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        if summarize_phishing_evaluations is None:
            return {
                "total_evaluated": 0,
                "failed": sum(1 for item in results if not item.get("success")),
                "accuracy": 0,
                "precision": 0,
                "recall": 0,
                "f1_score": 0,
                "confusion_matrix": {},
                "misclassifications": [],
            }
        return summarize_phishing_evaluations(results)

    def _confidence_percent(self, value: Any) -> float:
        try:
            confidence = float(value or 0)
        except (TypeError, ValueError):
            confidence = 0.0
        if confidence <= 1:
            confidence *= 100
        return round(confidence, 1)

    def _duration_ms(self, started_monotonic: float) -> int:
        return max(0, int((time.monotonic() - started_monotonic) * 1000))

    def _run_status(self, total: int, failed: int) -> str:
        if total <= 0:
            return "failed"
        if failed == 0:
            return "completed"
        if failed >= total:
            return "failed"
        return "partial_failure"

    def _safe_error_message(self, exc: Exception) -> str:
        message = str(exc) or exc.__class__.__name__
        return message[:500]


class PhishingGuidedDemoRunStore:
    """Persist only guided-demo coordination; cases remain in the shared store."""

    def __init__(self, case_store):
        self.case_store = case_store

    @staticmethod
    def _actor_id(actor: Dict[str, Any]) -> str:
        return str(actor.get("id") or actor.get("user_id") or "unknown")

    def _collection(self):
        return self.case_store._require_collection(GUIDED_DEMO_COLLECTION)

    def _local_runs(self, data: Dict[str, Any]) -> List[Dict[str, Any]]:
        return data.setdefault("guided_demo_runs", [])

    def _ensure_indexes(self, collection) -> None:
        collection.create_index("run_id", unique=True, name="phishing_demo_run_id")
        collection.create_index([("actor_id", 1), ("request_key", 1)], unique=True, name="phishing_demo_actor_request")
        collection.create_index("active_slot", unique=True, sparse=True, name="phishing_demo_active_slot")
        collection.create_index([("updated_at", -1)], name="phishing_demo_updated_at")

    def find_by_request(self, actor: Dict[str, Any], request_key: str) -> Optional[Dict[str, Any]]:
        actor_id = self._actor_id(actor)
        if self.case_store.is_durable:
            found = self._collection().find_one({"actor_id": actor_id, "request_key": request_key})
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self._local_runs(self.case_store._read_local()) if item.get("actor_id") == actor_id and item.get("request_key") == request_key), None)

    def get(self, run_id: str) -> Optional[Dict[str, Any]]:
        if self.case_store.is_durable:
            found = self._collection().find_one({"run_id": run_id})
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self._local_runs(self.case_store._read_local()) if item.get("run_id") == run_id), None)

    def current(self, actor: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        actor_id = self._actor_id(actor)
        if self.case_store.is_durable:
            found = self._collection().find_one({"actor_id": actor_id}, sort=[("updated_at", -1)])
            return json_safe(found) if found else None
        with self.case_store._lock:
            rows = [copy.deepcopy(item) for item in self._local_runs(self.case_store._read_local()) if item.get("actor_id") == actor_id]
            return sorted(rows, key=lambda item: str(item.get("updated_at") or ""), reverse=True)[0] if rows else None

    def active(self) -> Optional[Dict[str, Any]]:
        if self.case_store.is_durable:
            found = self._collection().find_one({"active_slot": "single-org-phishing-guided-demo"})
            return json_safe(found) if found else None
        with self.case_store._lock:
            return next((copy.deepcopy(item) for item in self._local_runs(self.case_store._read_local()) if item.get("active_slot")), None)

    def save(self, document: Dict[str, Any]) -> tuple[Dict[str, Any], bool]:
        with self.case_store._lock:
            existing = self.find_by_request({"id": document["actor_id"]}, document["request_key"])
            if existing:
                return existing, True
            if self.case_store.is_durable:
                collection = self._collection()
                self.case_store._assert_writes_allowed(collection)
                try:
                    self._ensure_indexes(collection)
                    collection.insert_one(copy.deepcopy(document))
                except DuplicateKeyError:
                    existing = self.find_by_request({"id": document["actor_id"]}, document["request_key"])
                    if existing:
                        return existing, True
                    raise PhishingTestRunBusyError("A guided phishing demo is already active")
                except PhishingTestRunBusyError:
                    raise
                except Exception as exc:
                    raise RuntimeError("Durable guided demo write failed") from exc
            else:
                data = self.case_store._read_local()
                runs = self._local_runs(data)
                if any(item.get("active_slot") for item in runs):
                    raise PhishingTestRunBusyError("A guided phishing demo is already active")
                runs.append(copy.deepcopy(document))
                self.case_store._write_local(data)
            return copy.deepcopy(document), False

    def update(self, run_id: str, worker_id: str, updates: Dict[str, Any], *, terminal: bool = False) -> Dict[str, Any]:
        updates = copy.deepcopy(updates)
        updates["updated_at"] = datetime.now(timezone.utc).isoformat()
        updates["heartbeat_at"] = updates["updated_at"]
        with self.case_store._lock:
            if self.case_store.is_durable:
                collection = self._collection()
                self.case_store._assert_writes_allowed(collection)
                operation: Dict[str, Any] = {"$set": updates, "$inc": {"version": 1}}
                if terminal:
                    operation["$unset"] = {"active_slot": ""}
                ownership_filter = {"run_id": run_id, "worker_id": worker_id, "status": {"$in": sorted(GUIDED_DEMO_ACTIVE_STATUSES)}}
                if not terminal:
                    ownership_filter["cancel_requested"] = {"$ne": True}
                found = collection.find_one_and_update(
                    ownership_filter,
                    operation,
                    return_document=ReturnDocument.AFTER,
                )
                if not found:
                    raise RuntimeError("Guided demo worker lost ownership")
                return json_safe(found)
            data = self.case_store._read_local()
            target = next((item for item in self._local_runs(data) if item.get("run_id") == run_id), None)
            if not target or target.get("worker_id") != worker_id or target.get("status") not in GUIDED_DEMO_ACTIVE_STATUSES or (not terminal and target.get("cancel_requested")):
                raise RuntimeError("Guided demo worker lost ownership")
            target.update(updates)
            target["version"] = int(target.get("version", 0)) + 1
            if terminal:
                target.pop("active_slot", None)
            self.case_store._write_local(data)
            return copy.deepcopy(target)

    def request_stop(self, run_id: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        actor_id = self._actor_id(actor)
        run = self.get(run_id)
        if not run:
            raise KeyError(run_id)
        if run.get("actor_id") != actor_id and str(actor.get("role")) != "admin":
            raise PermissionError("Guided demo run is owned by another actor")
        if run.get("status") in GUIDED_DEMO_TERMINAL_STATUSES:
            return run
        updates = {"cancel_requested": True, "status": "stopping", "updated_at": datetime.now(timezone.utc).isoformat()}
        if self.case_store.is_durable:
            collection = self._collection()
            self.case_store._assert_writes_allowed(collection)
            collection.update_one({"run_id": run_id}, {"$set": updates})
        else:
            with self.case_store._lock:
                data = self.case_store._read_local()
                target = next(item for item in self._local_runs(data) if item.get("run_id") == run_id)
                target.update(updates)
                self.case_store._write_local(data)
        return self.get(run_id)


class PhishingGuidedDemoService:
    """Bounded one-click coordinator over existing phishing workflow services."""

    def __init__(self, investigation_service=None, *, pace_seconds: float = 0.75, poll_seconds: float = 0.5, human_timeout_seconds: float = 600.0):
        if investigation_service is None:
            investigation_service = get_phishing_investigation_service()
        self.investigations = investigation_service
        self.store = PhishingGuidedDemoRunStore(investigation_service.store)
        self.pace_seconds = max(0.0, min(float(pace_seconds), 5.0))
        self.poll_seconds = max(0.05, min(float(poll_seconds), 2.0))
        self.human_timeout_seconds = max(1.0, min(float(human_timeout_seconds), 900.0))
        self._threads: Dict[str, threading.Thread] = {}

    @staticmethod
    def _authorized(actor: Dict[str, Any]) -> None:
        if str(actor.get("role", "user")) not in {"admin", "analyst"}:
            raise PermissionError("Analyst or admin role required for guided demo")

    @staticmethod
    def _public(run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not run:
            return None
        allowed = {"schema_version", "run_id", "status", "terminal", "current_stage", "fixture_version", "events", "case_id", "case_status", "import_ids", "report_id", "cancel_requested", "started_at", "updated_at", "finished_at", "required_action", "failure_code", "failure_detail_safe", "assistant_mode", "real_enforcement", "version"}
        return {key: copy.deepcopy(value) for key, value in run.items() if key in allowed}

    def start(self, request_key: str, actor: Dict[str, Any]) -> tuple[Dict[str, Any], bool]:
        self._authorized(actor)
        if not request_key or len(request_key) > 200:
            raise ValueError("request_key is required and bounded")
        self._reconcile_stale(self.store.active())
        now = datetime.now(timezone.utc).isoformat()
        run_id = f"PHD-{uuid.uuid4().hex[:12].upper()}"
        worker_id = f"worker_{uuid.uuid4().hex}"
        document = {
            "schema_version": GUIDED_DEMO_SCHEMA_VERSION,
            "run_id": run_id,
            "actor_id": str(actor.get("id") or actor.get("user_id")),
            "actor": actor_record(actor),
            "request_key": request_key,
            "active_slot": "single-org-phishing-guided-demo",
            "worker_id": worker_id,
            "version": 0,
            "status": "queued",
            "terminal": False,
            "current_stage": "queued",
            "fixture_version": GUIDED_DEMO_FIXTURE_VERSION,
            "events": [],
            "case_id": None,
            "case_status": None,
            "import_ids": [],
            "report_id": None,
            "cancel_requested": False,
            "required_action": None,
            "failure_code": None,
            "failure_detail_safe": None,
            "assistant_mode": "disabled",
            "real_enforcement": False,
            "started_at": now,
            "updated_at": now,
            "heartbeat_at": now,
            "finished_at": None,
        }
        saved, idempotent = self.store.save(document)
        if not idempotent:
            thread = threading.Thread(target=self._run, args=(run_id, worker_id, actor), daemon=True, name=f"phishing-guided-{run_id}")
            self._threads[run_id] = thread
            thread.start()
        return self._public(saved), idempotent

    def get(self, run_id: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        run = self.store.get(run_id)
        if not run:
            raise KeyError(run_id)
        actor_id = str(actor.get("id") or actor.get("user_id"))
        if run.get("actor_id") != actor_id and str(actor.get("role")) != "admin":
            raise PermissionError("Guided demo run is owned by another actor")
        return self._public(self._reconcile_stale(run))

    def current(self, actor: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        self._authorized(actor)
        return self._public(self._reconcile_stale(self.store.current(actor)))

    def stop(self, run_id: str, actor: Dict[str, Any]) -> Dict[str, Any]:
        self._authorized(actor)
        return self._public(self.store.request_stop(run_id, actor))

    def _event(self, run_id: str, worker_id: str, stage: str, event_status: str, summary: str, **updates) -> Dict[str, Any]:
        current = self.store.get(run_id) or {}
        events = list(current.get("events") or [])
        events.append({"event_id": f"PHDE-{uuid.uuid4().hex[:12].upper()}", "sequence": len(events) + 1, "stage": stage, "status": event_status, "summary": summary[:300], "timestamp": datetime.now(timezone.utc).isoformat()})
        updates.update({"events": events[-100:], "current_stage": stage})
        return self.store.update(run_id, worker_id, updates)

    def _reconcile_stale(self, run: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not run or run.get("status") not in GUIDED_DEMO_ACTIVE_STATUSES:
            return run
        thread = self._threads.get(str(run.get("run_id")))
        if thread and thread.is_alive():
            return run
        try:
            heartbeat = datetime.fromisoformat(str(run.get("heartbeat_at") or run.get("updated_at")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            heartbeat = datetime.now(timezone.utc) - timedelta(seconds=GUIDED_DEMO_STALE_SECONDS + 1)
        if datetime.now(timezone.utc) - heartbeat <= timedelta(seconds=GUIDED_DEMO_STALE_SECONDS):
            return run
        return self._terminal(
            str(run["run_id"]),
            str(run["worker_id"]),
            "interrupted",
            "interrupted",
            "The demo worker stopped before completion; persisted artifacts were preserved",
            failure_code="worker_interrupted",
            failure_detail_safe="Start a new demo run when ready.",
        )

    def _terminal(self, run_id: str, worker_id: str, status: str, stage: str, summary: str, *, failure_code: Optional[str] = None, failure_detail_safe: Optional[str] = None, **updates) -> Dict[str, Any]:
        current = self.store.get(run_id) or {}
        events = list(current.get("events") or [])
        events.append({"event_id": f"PHDE-{uuid.uuid4().hex[:12].upper()}", "sequence": len(events) + 1, "stage": stage, "status": status, "summary": summary[:300], "timestamp": datetime.now(timezone.utc).isoformat()})
        updates.update({"events": events[-100:], "status": status, "terminal": True, "current_stage": stage, "required_action": None, "failure_code": failure_code, "failure_detail_safe": failure_detail_safe, "finished_at": datetime.now(timezone.utc).isoformat()})
        return self.store.update(run_id, worker_id, updates, terminal=True)

    def _cancelled(self, run_id: str) -> bool:
        return bool((self.store.get(run_id) or {}).get("cancel_requested"))

    def _sleep_bounded(self, run_id: str, seconds: float) -> bool:
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if self._cancelled(run_id):
                return False
            time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
        return True

    def _run(self, run_id: str, worker_id: str, actor: Dict[str, Any]) -> None:
        try:
            self._event(run_id, worker_id, "queued", "completed", "Guided demo worker started", status="feeding_events")
            case_id = None
            import_ids = []
            for index, fixture in enumerate(GUIDED_DEMO_FIXTURES, start=1):
                if self._cancelled(run_id):
                    self._terminal(run_id, worker_id, "stopped", "stopped", "Demo stopped; persisted artifacts were preserved")
                    return
                import_id = f"demo-{run_id.lower()}-{index}"
                self._event(run_id, worker_id, "import", "started", f"Importing synthetic event {index} of {len(GUIDED_DEMO_FIXTURES)}", status="feeding_events")
                payload = {
                    "schema_version": "1.0",
                    "import_id": import_id,
                    "source": "acds-synthetic-demo",
                    "data_scope": "demo",
                    "provenance": {"kind": "one_click_demo", "demo_run_id": run_id, "fixture_id": fixture["fixture_id"], "fixture_version": GUIDED_DEMO_FIXTURE_VERSION, "synthetic": "true"},
                    "records": [{"source_record_id": fixture["fixture_id"], "event_id": fixture["fixture_id"], "event_time": fixture["event_time"], "sender": fixture["sender"], "subject": fixture["subject"], "content": fixture["content"], "metadata": {"synthetic": "true"}}],
                }
                imported, _ = self.investigations.import_batch(payload, actor)
                record = (imported.get("records") or [{}])[0]
                import_ids.append(import_id)
                if record.get("outcome") == "failed" or not record.get("case_id"):
                    raise RuntimeError("Synthetic demo import did not produce a completed investigation")
                candidate = self.investigations.get(record["case_id"])
                if candidate and (candidate.get("detection") or {}).get("is_phishing"):
                    case_id = candidate["case_id"]
                self._event(run_id, worker_id, "import", "completed", f"Synthetic event {index} persisted", import_ids=import_ids)
                if index < len(GUIDED_DEMO_FIXTURES) and not self._sleep_bounded(run_id, self.pace_seconds):
                    self._terminal(run_id, worker_id, "stopped", "stopped", "Demo stopped; persisted artifacts were preserved", import_ids=import_ids)
                    return
            if not case_id:
                self._terminal(run_id, worker_id, "failed", "detection", "Suspicious fixture was not detected; no safe result was invented", failure_code="fixture_not_detected", import_ids=import_ids)
                return
            case = self.investigations.get(case_id)
            self._event(run_id, worker_id, "case_persisted", "completed", "Suspicious investigation persisted", case_id=case_id, case_status=case.get("status"), import_ids=import_ids, status="awaiting_decision", required_action="record_true_positive_decision")
            wait_started = time.monotonic()
            while True:
                if self._cancelled(run_id):
                    self._terminal(run_id, worker_id, "stopped", "stopped", "Demo stopped before simulated response", case_id=case_id)
                    return
                if time.monotonic() - wait_started > self.human_timeout_seconds:
                    self._terminal(run_id, worker_id, "timed_out", "analyst_decision", "Timed out waiting for analyst decision", failure_code="human_action_timeout", case_id=case_id)
                    return
                case = self.investigations.get(case_id)
                if case.get("status") == "response_pending":
                    self._event(run_id, worker_id, "analyst_decision", "completed", "True-positive decision recorded; response proposal is ready", case_status=case.get("status"), status="awaiting_approval", required_action="approve_simulated_response")
                    break
                if case.get("status") in {"closed", "response_rejected", "detection_failed"}:
                    self._terminal(run_id, worker_id, "rejected", "analyst_decision", "Demo ended without an approved response", case_id=case_id, case_status=case.get("status"))
                    return
                self._event(run_id, worker_id, "analyst_decision", "waiting", "Waiting for a true-positive analyst decision", case_id=case_id, case_status=case.get("status"), status="awaiting_decision", required_action="record_true_positive_decision")
                time.sleep(self.poll_seconds)
            while True:
                if self._cancelled(run_id):
                    self._terminal(run_id, worker_id, "stopped", "stopped", "Demo stopped before simulated execution", case_id=case_id)
                    return
                if time.monotonic() - wait_started > self.human_timeout_seconds:
                    self._terminal(run_id, worker_id, "timed_out", "approval", "Timed out waiting for response approval", failure_code="human_action_timeout", case_id=case_id)
                    return
                case = self.investigations.get(case_id)
                if case.get("status") in {"response_approved", "response_completed"}:
                    self._event(run_id, worker_id, "approval", "completed", "Exact simulated response proposal approved", case_status=case.get("status"), status="simulated_response", required_action=None)
                    break
                if case.get("status") in {"response_rejected", "closed"}:
                    self._terminal(run_id, worker_id, "rejected", "approval", "Response proposal was rejected; no action executed", case_id=case_id, case_status=case.get("status"))
                    return
                self._event(run_id, worker_id, "approval", "waiting", "Waiting for explicit human approval", case_id=case_id, case_status=case.get("status"), status="awaiting_approval", required_action="approve_simulated_response")
                time.sleep(self.poll_seconds)
            if self._cancelled(run_id):
                self._terminal(run_id, worker_id, "stopped", "stopped", "Demo stopped before simulated execution", case_id=case_id)
                return
            completed = case if case.get("status") == "response_completed" else self.investigations.execute_response(case_id, actor)
            self._event(run_id, worker_id, "simulated_response", "completed", "Approval-gated simulated response completed; no enforcement ran", case_status=completed.get("status"), status="reporting")
            reported = self.investigations.generate_report(case_id, actor)
            report_id = (reported.get("report") or {}).get("report_id") or reported.get("report_id")
            if not report_id:
                raise RuntimeError("Matching PDF was not generated")
            self._terminal(run_id, worker_id, "completed", "report", "Matching PDF generated for the persisted investigation", case_id=case_id, case_status=reported.get("status"), report_id=report_id)
        except Exception as exc:
            try:
                self._terminal(run_id, worker_id, "failed", "failure", "Guided demo failed; persisted artifacts were preserved", failure_code=exc.__class__.__name__, failure_detail_safe="The current stage could not be completed. Review server diagnostics and retry.")
            except Exception:
                logger.exception("Unable to persist guided demo failure", extra={"run_id": run_id})
        finally:
            self._threads.pop(run_id, None)


_service_instance: Optional[PhishingTestRunService] = None
_guided_demo_service_instance: Optional[PhishingGuidedDemoService] = None


def get_phishing_test_run_service() -> PhishingTestRunService:
    global _service_instance
    if _service_instance is None:
        _service_instance = PhishingTestRunService()
    return _service_instance


def get_phishing_guided_demo_service() -> PhishingGuidedDemoService:
    global _guided_demo_service_instance
    if _guided_demo_service_instance is None:
        _guided_demo_service_instance = PhishingGuidedDemoService()
    return _guided_demo_service_instance

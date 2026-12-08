"""
Threat Detection API Routes
============================
API endpoints for email scanning and threat detection.

Version: 2.0.0 - Orchestrator-based pipeline
Pipeline: Detection → Explainability → Orchestrator → Response
"""

import time
import logging
import json
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Depends, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, ConfigDict, field_validator

try:
    from services import phishing_investigation_service as service_module
    from services.phishing_investigation_service import (
        EventConflict,
        MAX_CONTENT_LENGTH,
        PersistenceUnavailable,
        StateConflict,
        get_phishing_investigation_service,
    )
except ImportError:
    from backend.services import phishing_investigation_service as service_module
    from backend.services.phishing_investigation_service import (
        EventConflict,
        MAX_CONTENT_LENGTH,
        PersistenceUnavailable,
        StateConflict,
        get_phishing_investigation_service,
    )

logger = logging.getLogger(__name__)
try:
    from api.routes.auth import get_current_user, get_user_by_email
except ImportError:
    from backend.api.routes.auth import get_current_user, get_user_by_email

try:
    from services.phishing_knowledge_service import get_phishing_knowledge_service
except ImportError:
    from backend.services.phishing_knowledge_service import get_phishing_knowledge_service

# Define request/response models
class EmailScanRequest(BaseModel):
    content: str = Field(..., description="Email content to scan")
    sender: Optional[str] = Field(None, description="Sender email address")
    subject: Optional[str] = Field(None, description="Email subject line")
    recipient: Optional[str] = Field(None, description="Recipient email address")
    email_id: Optional[str] = Field(None, description="Optional email identifier")

class EmailScanBatchRequest(BaseModel):
    emails: List[EmailScanRequest]

class PhishingTestRunRequest(BaseModel):
    count: int = Field(default=5, ge=1, le=50, description="Number of dataset emails to process")
    include_legitimate: bool = Field(default=True, description="Include legitimate emails in the test run")
    seed: Optional[int] = Field(default=None, ge=0, description="Optional seed for reproducible dataset sampling")
    scenario_id: Optional[str] = Field(default=None, description="Versioned curated demo scenario identifier")
    scenario_version: str = Field(default="1.0", description="Curated demo scenario version")

class PhishingReviewRequest(BaseModel):
    scan_id: str = Field(..., min_length=1, description="Scan identifier to review")
    verdict: str = Field(..., description="true_positive, false_positive, false_negative, true_negative, or needs_review")
    analyst: Optional[str] = Field(default=None, description="Analyst identifier")
    notes: Optional[str] = Field(default=None, max_length=2000, description="Optional review notes")

class QuickScanRequest(BaseModel):
    content: str = Field(..., min_length=1, description="Text content to analyze")


class PhishingInvestigationRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=MAX_CONTENT_LENGTH)
    event_id: Optional[str] = Field(None, min_length=1, max_length=200)
    event_time: Optional[datetime] = None
    source: str = Field(default="analyst_api", min_length=1, max_length=128)
    provenance: Optional[Dict[str, Any]] = None
    email_id: Optional[str] = Field(None, max_length=200)
    sender: Optional[str] = Field(None, max_length=512)
    recipient: Optional[str] = Field(None, max_length=512)
    subject: Optional[str] = Field(None, max_length=10_000)


class EmailImportRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_record_id: str = Field(..., min_length=1, max_length=200)
    event_time: datetime
    sender: Optional[str] = Field(None, max_length=512)
    recipient: Optional[str] = Field(None, max_length=512)
    subject: Optional[str] = Field(None, max_length=10_000)
    content: str = Field(..., min_length=1, max_length=MAX_CONTENT_LENGTH)
    metadata: Dict[str, str] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, value):
        if len(value) > 32 or any(len(str(key)) > 128 or len(str(item)) > 512 for key, item in value.items()):
            raise ValueError("metadata is limited to 32 entries with bounded key/value lengths")
        return value


class EmailBatchImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field("1.0", pattern=r"^1\.0$")
    import_id: str = Field(..., min_length=1, max_length=200)
    source: str = Field(..., min_length=1, max_length=128)
    provenance: Dict[str, str] = Field(default_factory=dict)
    records: List[EmailImportRecord] = Field(..., min_length=1, max_length=100)

    @field_validator("provenance")
    @classmethod
    def validate_provenance(cls, value):
        if len(value) > 32 or any(len(str(key)) > 128 or len(str(item)) > 512 for key, item in value.items()):
            raise ValueError("provenance is limited to 32 bounded entries")
        return value

class AnalystDecisionRequest(BaseModel):
    decision: str = Field(..., description="true_positive, false_positive, or needs_review")
    notes: Optional[str] = Field(None, max_length=2_000)


class ResponseApprovalRequest(BaseModel):
    approved: bool
    notes: Optional[str] = Field(None, max_length=2_000)
    expected_proposal_version: Optional[int] = Field(None, ge=1)


class PhishingCaseAssignmentRequest(BaseModel):
    assignee_id: Optional[str] = Field(None, min_length=1, max_length=200)
    expected_assignment_version: int = Field(..., ge=0)
class InvestigationAgentStartRequest(BaseModel):
    request_key: Optional[str] = Field(None, min_length=1, max_length=200)


class PhishingGuidedDemoStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_key: str = Field(..., min_length=1, max_length=200)


class FullDemoStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_key: str = Field(..., min_length=1, max_length=200)


class PhishingRunbookVersionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=1, max_length=200)
    source: Dict[str, str]
    review_date: str = Field(..., min_length=10, max_length=32)
    applicability: Dict[str, Any]
    guidance: List[Dict[str, str]] = Field(..., min_length=1, max_length=12)

# Import services - Orchestrator-based architecture
try:
    from ml.phishing_service import get_phishing_service
    from agents.orchestrator_agent import get_orchestrator_agent
    from agents.detection_agent import get_detection_agent
    from agents.explainability_agent import get_explainability_agent
    from agents.response_agent import get_response_agent
    from services.phishing_lifecycle import build_phishing_lifecycle_trace
    from services.phishing_test_run_service import (
        PhishingTestRunBusyError,
        get_phishing_guided_demo_service,
        get_phishing_test_run_service,
    )
    from services.full_demo_service import FullDemoService
    from services.phishing_repository import get_phishing_repository
    from services.phishing_review_service import get_phishing_review_service
except ImportError:
    try:
        from backend.ml.phishing_service import get_phishing_service
        from backend.agents.orchestrator_agent import get_orchestrator_agent
        from backend.agents.detection_agent import get_detection_agent
        from backend.agents.explainability_agent import get_explainability_agent
        from backend.agents.response_agent import get_response_agent
        from backend.services.phishing_lifecycle import build_phishing_lifecycle_trace
        from backend.services.phishing_test_run_service import (
            PhishingTestRunBusyError,
            get_phishing_guided_demo_service,
            get_phishing_test_run_service,
        )
        from backend.services.full_demo_service import FullDemoService
        from backend.services.phishing_repository import get_phishing_repository
        from backend.services.phishing_review_service import get_phishing_review_service
    except ImportError:
        get_phishing_service = None
        get_orchestrator_agent = None
        get_detection_agent = None
        get_explainability_agent = None
        get_response_agent = None
        build_phishing_lifecycle_trace = None

        class PhishingTestRunBusyError(RuntimeError):
            pass

        get_phishing_test_run_service = None
        get_phishing_guided_demo_service = None
        FullDemoService = None
        get_phishing_repository = None
        get_phishing_review_service = None


try:
    from services.phishing_investigation_agent import get_phishing_investigation_agent
except ImportError:
    from backend.services.phishing_investigation_agent import get_phishing_investigation_agent
router = APIRouter(prefix="/threats", tags=["Threat Detection"])

# Import database (optional - fallback to in-memory)
try:
    from database.connection import get_collection
    USE_DATABASE = True
except ImportError:
    USE_DATABASE = False
    get_collection = None

# In-memory threat storage (fallback)
import random
_threats_db = {}


def _phishing_error_response(
    status_code: int,
    error_code: str,
    message: str,
    retryable: bool = False,
    context: Optional[dict] = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "success": False,
            "error_code": error_code,
            "message": message,
            "detail": message,
            "retryable": retryable,
            "context": context or {},
        },
    )


def _safe_iso(value):
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if value:
        return str(value)
    return datetime.now(timezone.utc).isoformat()


def _normalize_scan_email(scan: dict) -> dict:
    return {
        "id": scan.get("scan_id", str(scan.get("_id"))),
        "scan_id": scan.get("scan_id", str(scan.get("_id"))),
        "threat_id": scan.get("threat_id"),
        "incident_id": scan.get("incident_id"),
        "report_id": scan.get("report_id"),
        "sender": scan.get("email_sender", "Unknown"),
        "subject": scan.get("email_subject", "No subject"),
        "content": scan.get("email_content", "")[:200],
        "sample_id": scan.get("email_id"),
        "sample_index": scan.get("sample_index"),
        "prediction": "Phishing" if scan.get("is_phishing") else "Safe",
        "confidence": round(scan.get("confidence", 0) * 100 if scan.get("confidence", 0) <= 1 else scan.get("confidence", 0), 1),
        "severity": scan.get("risk_level", "LOW"),
        "features": scan.get("indicators", {}),
        "evidence": scan.get("evidence", []),
        "expected_label": scan.get("expected_label"),
        "predicted_label": scan.get("predicted_label"),
        "expected_is_phishing": scan.get("expected_is_phishing"),
        "predicted_is_phishing": scan.get("predicted_is_phishing"),
        "correct": scan.get("correct"),
        "evaluation_outcome": scan.get("evaluation_outcome"),
        "evaluation": scan.get("evaluation"),
        "review_id": scan.get("review_id"),
        "review_status": scan.get("review_status"),
        "analyst_verdict": scan.get("analyst_verdict"),
        "feedback_type": scan.get("feedback_type"),
        "correct_label": scan.get("correct_label"),
        "reviewed_by": scan.get("reviewed_by"),
        "reviewed_at": _safe_iso(scan.get("reviewed_at")) if scan.get("reviewed_at") else None,
        "review_notes": scan.get("review_notes"),
        "lifecycle_state": scan.get("lifecycle_state"),
        "lifecycle_trace": scan.get("lifecycle_trace"),
        "response_actions": scan.get("response_actions") or scan.get("actions_taken", []),
        "action_records": scan.get("action_records") or [],
        "response_summary": scan.get("response_summary"),
        "report_status": scan.get("report_status"),
        "scanned_at": _safe_iso(scan.get("scanned_at")),
        "data_source": scan.get("data_source", "manual"),
        "run_id": scan.get("run_id") or scan.get("session_id"),
        "scenario_id": scan.get("scenario_id"),
        "scenario_version": scan.get("scenario_version"),
    }


def _normalize_threat(threat: dict) -> dict:
    return {
        "id": threat.get("threat_id", str(threat.get("_id"))),
        "type": threat.get("threat_type", "Phishing"),
        "severity": threat.get("severity", "MEDIUM"),
        "confidence": threat.get("confidence", 0),
        "status": str(threat.get("status", "active")).title(),
        "source": threat.get("email_sender", "unknown"),
        "subject": threat.get("email_subject", "No subject"),
        "detected_at": _safe_iso(threat.get("detected_at")),
        "description": threat.get("email_content_preview") or "Suspicious email detected",
        "module": threat.get("module", "phishing"),
        "action_taken": threat.get("action_taken"),
        "actions": threat.get("response_actions") or threat.get("actions_taken", []),
        "action_records": threat.get("action_records") or [],
        "expected_label": threat.get("expected_label"),
        "predicted_label": threat.get("predicted_label"),
        "expected_is_phishing": threat.get("expected_is_phishing"),
        "predicted_is_phishing": threat.get("predicted_is_phishing"),
        "correct": threat.get("correct"),
        "evaluation_outcome": threat.get("evaluation_outcome"),
        "evaluation": threat.get("evaluation"),
        "review_id": threat.get("review_id"),
        "review_status": threat.get("review_status"),
        "analyst_verdict": threat.get("analyst_verdict"),
        "feedback_type": threat.get("feedback_type"),
        "correct_label": threat.get("correct_label"),
        "reviewed_by": threat.get("reviewed_by"),
        "reviewed_at": _safe_iso(threat.get("reviewed_at")) if threat.get("reviewed_at") else None,
        "review_notes": threat.get("review_notes"),
        "lifecycle_state": threat.get("lifecycle_state"),
        "lifecycle_trace": threat.get("lifecycle_trace"),
        "response_summary": threat.get("response_summary"),
        "run_id": threat.get("run_id") or threat.get("session_id"),
        "scenario_id": threat.get("scenario_id"),
        "scenario_version": threat.get("scenario_version"),
        "report_status": threat.get("report_status"),
        "report_id": threat.get("report_id"),
    }


def _build_lifecycle_trace(
    pipeline_result: dict,
    is_phishing: bool,
    actions_taken: Optional[List[str]] = None,
    report_id: Optional[str] = None,
) -> dict:
    if build_phishing_lifecycle_trace is None:
        return {
            "state": pipeline_result.get("lifecycle_state", "reported" if report_id else "resolved"),
            "report_status": "generated" if report_id else ("pending" if is_phishing else "not_required"),
            "actions": actions_taken or [],
            "response_summary": "Lifecycle helper unavailable",
            "response_details": {},
            "stages": [],
        }
    return build_phishing_lifecycle_trace(
        pipeline_result,
        is_phishing=is_phishing,
        actions_taken=actions_taken or [],
        report_id=report_id,
    )


def save_scan_to_database(scan_data: dict) -> Optional[str]:
    """Save scan result through the phishing repository and return scan_id."""
    if not get_phishing_repository:
        return None

    lifecycle_trace = _build_lifecycle_trace(
        scan_data.get("pipeline_result", {}),
        bool(scan_data.get("is_phishing", False)),
        scan_data.get("actions_taken", []),
    )
    scan_doc = {
        "scan_id": f"SCAN-{random.randint(10000, 99999)}",
        "email_content": scan_data.get("content", "")[:500],
        "email_subject": scan_data.get("subject"),
        "email_sender": scan_data.get("sender"),
        "email_recipient": scan_data.get("recipient"),
        "is_phishing": scan_data.get("is_phishing", False),
        "confidence": scan_data.get("confidence", 0),
        "risk_level": scan_data.get("severity", "LOW"),
        "indicators": scan_data.get("indicators", {}),
        "evidence": scan_data.get("evidence", []),
        "incident_id": scan_data.get("incident_id"),
        "lifecycle_state": lifecycle_trace.get("state"),
        "lifecycle_trace": lifecycle_trace,
        "response_actions": lifecycle_trace.get("actions", []),
        "action_records": lifecycle_trace.get("action_records", []),
        "response_summary": lifecycle_trace.get("response_summary"),
        "response_details": lifecycle_trace.get("response_details", {}),
        "report_status": lifecycle_trace.get("report_status"),
        "processing_time_ms": scan_data.get("processing_time_ms", 0),
        "model_version": "2.0.0",
        "scanned_at": datetime.now(timezone.utc)
    }

    try:
        get_phishing_repository().save_scan(scan_doc)
        return scan_doc["scan_id"]
    except Exception as e:
        print(f"Error saving scan: {e}")
    return None


def save_threat_to_database(threat_data: dict) -> Optional[str]:
    """Save detected threat through the phishing repository and return threat_id."""
    if not get_phishing_repository:
        return None

    lifecycle_trace = _build_lifecycle_trace(
        threat_data.get("pipeline_result", {}),
        True,
        threat_data.get("actions_taken", []),
        threat_data.get("report_id"),
    )
    threat_doc = {
        "threat_id": f"THR-{random.randint(1000, 9999)}",
        "incident_id": threat_data.get("incident_id"),
        "scan_id": threat_data.get("scan_id"),
        "module": "phishing",
        "threat_type": threat_data.get("threat_type", "phishing"),
        "severity": threat_data.get("severity", "MEDIUM"),
        "status": "resolved" if threat_data.get("actions_taken") else "active",
        "confidence": threat_data.get("confidence", 0),
        "email_subject": threat_data.get("subject"),
        "email_sender": threat_data.get("sender"),
        "email_recipient": threat_data.get("recipient"),
        "email_content_preview": threat_data.get("content", "")[:200],
        "indicators": threat_data.get("indicators", {}),
        "risk_factors": threat_data.get("risk_factors", []),
        "actions_taken": threat_data.get("actions_taken", []),
        "action_taken": threat_data.get("action_taken"),
        "response_actions": lifecycle_trace.get("actions", []),
        "action_records": lifecycle_trace.get("action_records", []),
        "response_summary": lifecycle_trace.get("response_summary"),
        "response_details": lifecycle_trace.get("response_details", {}),
        "lifecycle_state": lifecycle_trace.get("state"),
        "lifecycle_trace": lifecycle_trace,
        "report_status": lifecycle_trace.get("report_status"),
        "report_id": threat_data.get("report_id"),
        "detected_at": datetime.now(timezone.utc),
        "updated_at": datetime.now(timezone.utc),
        "resolved_at": datetime.now(timezone.utc) if threat_data.get("actions_taken") else None
    }

    try:
        get_phishing_repository().save_threat(threat_doc)
        return threat_doc["threat_id"]
    except Exception as e:
        print(f"Error saving threat: {e}")
    return None


@router.get("/list")
async def list_threats(
    limit: int = Query(50, le=200),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    current_user: dict = Depends(get_current_user),
):
    """
    List all detected threats.
    
    Returns paginated list of threats with optional filtering.
    """
    if not get_phishing_repository:
        return {
            "success": True,
            "threats": [],
            "total": 0,
            "data_source": "empty",
            "message": "Phishing repository is not available."
        }

    repository_result = get_phishing_repository().list_threats(
        limit=limit,
        severity=severity,
        status=status,
    )
    threats = [_normalize_threat(threat) for threat in repository_result.records]

    if threats:
        return {
            "success": True,
            "threats": threats,
            "total": len(threats),
            "data_source": repository_result.data_source
        }
    
    return {
        "success": True,
        "threats": [],
        "total": 0,
        "data_source": "empty",
        "message": "No persisted threats found."
    }


@router.get("/scans/list")
async def list_scanned_emails(
    limit: int = Query(50, le=200),
    is_phishing: Optional[bool] = None,
    current_user: dict = Depends(get_current_user),
):
    """
    List all scanned emails from the database.
    
    Returns paginated list of email scans with their results.
    Used by the Email Phishing page to show scan history.
    """
    emails = []
    if not get_phishing_repository:
        return {
            "success": True,
            "emails": [],
            "total": 0,
            "data_source": "empty",
            "message": "Phishing repository is not available."
        }

    repository_result = get_phishing_repository().list_scans(
        limit=limit,
        is_phishing=is_phishing,
    )
    emails = [_normalize_scan_email(scan) for scan in repository_result.records]

    if emails:
        return {
            "success": True,
            "emails": emails,
            "total": len(emails),
            "data_source": repository_result.data_source
        }
    
    return {
        "success": True,
        "emails": [],
        "total": 0,
        "data_source": "empty",
        "message": "No persisted email scans found. Run the Email Phishing test to generate scans."
    }


@router.post("/scan")
async def scan_email(request: EmailScanRequest, current_user: dict = Depends(get_current_user)):
    """
    Scan an email through the full orchestrator pipeline.
    
    Pipeline: Detection → Explainability → Response
    
    Returns comprehensive analysis with:
    - Detection results (is_phishing, confidence, risk_score, severity)
    - Explainability (IOCs, keywords, evidence, explanation)
    - Response actions (if phishing detected)
    - Incident tracking (incident_id for follow-up)
    """
    start_time = time.time()
    
    if not get_orchestrator_agent:
        raise HTTPException(status_code=503, detail="Orchestrator service not available")
    
    try:
        # Get orchestrator and process email
        orchestrator = get_orchestrator_agent()
        result = orchestrator.process_email(request.content, request.email_id)
        
        # Add request context to result
        if request.sender:
            result['sender'] = request.sender
        if request.subject:
            result['subject'] = request.subject
        if request.recipient:
            result['recipient'] = request.recipient
        
        processing_time = (time.time() - start_time) * 1000
        result['processing_time_ms'] = round(processing_time, 2)
        
        # Save to database
        detection = result.get('pipeline_results', {}).get('detection', {})
        explainability = result.get('pipeline_results', {}).get('explainability', {})
        response = result.get('pipeline_results', {}).get('response', {})
        is_phishing = detection.get('is_phishing', False)
        actions_taken = response.get('actions_executed', []) or []
        action_records = response.get('action_records') or response.get('response_actions') or []
        lifecycle_trace = _build_lifecycle_trace(result, is_phishing, actions_taken)
        result['lifecycle_state'] = lifecycle_trace.get("state")
        result['lifecycle_trace'] = lifecycle_trace
        result['response_summary'] = lifecycle_trace.get("response_summary")
        
        scan_data = {
            "content": request.content,
            "subject": request.subject,
            "sender": request.sender,
            "recipient": request.recipient,
            "is_phishing": is_phishing,
            "confidence": detection.get('confidence', 0),
            "severity": result.get('severity', 'LOW'),
            "processing_time_ms": result['processing_time_ms'],
            "indicators": explainability.get('iocs', {}),
            "evidence": explainability.get('evidence', []),
            "incident_id": result.get('incident_id'),
            "actions_taken": actions_taken,
            "action_records": action_records,
            "lifecycle_trace": lifecycle_trace,
            "pipeline_result": result,
        }
        
        scan_id = save_scan_to_database(scan_data)
        if scan_id:
            result['scan_id'] = scan_id
        
        # If phishing detected, also save as threat
        if is_phishing:
            threat_data = {
                "threat_type": "phishing",
                "severity": result.get('severity', 'MEDIUM'),
                "confidence": detection.get('confidence', 0),
                "subject": request.subject,
                "sender": request.sender,
                "recipient": request.recipient,
                "content": request.content,
                "indicators": scan_data["indicators"],
                "risk_factors": detection.get('risk_factors', []),
                "action_taken": actions_taken[0] if actions_taken else None,
                "actions_taken": actions_taken,
                "action_records": action_records,
                "incident_id": result.get('incident_id'),
                "scan_id": scan_id,
                "pipeline_result": result,
            }
            threat_id = save_threat_to_database(threat_data)
            if threat_id:
                result['threat_id'] = threat_id
                if get_phishing_repository and scan_id:
                    get_phishing_repository().update_scan(scan_id, {"threat_id": threat_id})
        
        return {
            "success": True,
            "result": result
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/investigations/import", status_code=201)
async def import_phishing_investigations(
    http_request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Synchronously import bounded metadata/text-only email records into cases."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for email import")
    chunks = []
    body_size = 0
    async for chunk in http_request.stream():
        body_size += len(chunk)
        if body_size > service_module.MAX_IMPORT_BYTES:
            raise HTTPException(status_code=413, detail=f"Import request exceeds {service_module.MAX_IMPORT_BYTES} bytes")
        chunks.append(chunk)
    body = b"".join(chunks)
    try:
        raw_payload = json.loads(body.decode("utf-8"))
        request = EmailBatchImportRequest.model_validate(raw_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=422, detail="Import request must be valid UTF-8 JSON") from exc
    except Exception as exc:
        # Pydantic error details can echo the submitted content. Keep the
        # client-facing error actionable without returning email text.
        raise HTTPException(status_code=422, detail="Invalid email import payload") from exc
    try:
        imported, idempotent = get_phishing_investigation_service().import_batch(request.model_dump(mode="json"), current_user)
        return {"success": True, "import": imported, "idempotent": idempotent, "processing": "synchronous"}
    except EventConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Email import failed") from exc


def _guided_demo_service_or_503():
    if not get_phishing_guided_demo_service:
        raise HTTPException(status_code=503, detail="Guided phishing demo is unavailable")
    return get_phishing_guided_demo_service()


_full_demo_service_instance = None


def _full_demo_service_or_503():
    global _full_demo_service_instance
    if not FullDemoService:
        raise HTTPException(status_code=503, detail="Full demo is unavailable")
    if _full_demo_service_instance is None:
        _full_demo_service_instance = FullDemoService()
    return _full_demo_service_instance


@router.post("/full-demo-runs")
async def start_full_demo(request: FullDemoStartRequest, current_user: dict = Depends(get_current_user)):
    """Start one durable parent run across the four inert module fixtures."""
    try:
        run, idempotent = _full_demo_service_or_503().start(request.request_key, current_user)
        return {"success": True, "run": run, "idempotent": idempotent}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409 if "already active" in str(exc) else 503, detail=str(exc)) from exc


@router.get("/full-demo-runs/current")
async def get_current_full_demo(current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _full_demo_service_or_503().current(current_user)}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/full-demo-runs/{run_id}")
async def get_full_demo(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _full_demo_service_or_503().get(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Full demo run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/full-demo-runs/{run_id}/stop")
async def stop_full_demo(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _full_demo_service_or_503().stop(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Full demo run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/phishing/demo-runs")
async def start_phishing_guided_demo(
    request: PhishingGuidedDemoStartRequest,
    current_user: dict = Depends(get_current_user),
):
    """Start one idempotent synthetic demo through the canonical import path."""
    try:
        run, idempotent = _guided_demo_service_or_503().start(request.request_key, current_user)
        return {"success": True, "run": run, "idempotent": idempotent}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except PhishingTestRunBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/phishing/demo-runs/current")
async def get_current_phishing_guided_demo(current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _guided_demo_service_or_503().current(current_user)}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/phishing/demo-runs/{run_id}")
async def get_phishing_guided_demo(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _guided_demo_service_or_503().get(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Guided demo run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/phishing/demo-runs/{run_id}/stop")
async def stop_phishing_guided_demo(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": _guided_demo_service_or_503().stop(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Guided demo run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

@router.get("/investigations/import/{import_id}")
async def get_phishing_import(import_id: str, current_user: dict = Depends(get_current_user)):
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for import status")
    try:
        imported = get_phishing_investigation_service().get_import(import_id)
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not imported:
        raise HTTPException(status_code=404, detail="Import not found")
    return {"success": True, "import": imported}


@router.post("/investigations/import/{import_id}/resume", status_code=200)
async def resume_phishing_import(import_id: str, current_user: dict = Depends(get_current_user)):
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for import recovery")
    try:
        imported = get_phishing_investigation_service().resume_import(import_id, current_user)
        return {"success": True, "import": imported, "processing": "synchronous_resume"}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Import not found") from exc
    except (StateConflict, EventConflict) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

@router.post("/investigations", status_code=201)
async def submit_phishing_investigation(
    request: PhishingInvestigationRequest,
    current_user: dict = Depends(get_current_user),
):
    """Submit one email to the canonical detector/evidence pipeline."""
    try:
        service = get_phishing_investigation_service()
        case = service.submit(request.model_dump(), current_user)
        return {
            "success": True,
            "case": case,
            "persistence": service.store.persistence_status(),
            "idempotent": case["event"]["event_id"] == request.event_id if request.event_id else False,
        }
    except EventConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Investigation submission failed") from exc


@router.get("/investigations")
async def list_phishing_investigations(
    page: int = Query(1, ge=1, le=10000),
    page_size: int = Query(25, ge=1, le=100),
    status: Optional[str] = Query(None, description="Comma-separated case statuses"),
    severity: Optional[str] = Query(None),
    assigned_to: Optional[str] = Query(None, min_length=1, max_length=200),
    unassigned: bool = Query(False),
    mine: bool = Query(False),
    created_from: Optional[datetime] = Query(None),
    created_to: Optional[datetime] = Query(None),
    sort_by: str = Query("updated_at"),
    sort_order: str = Query("desc"),
    current_user: dict = Depends(get_current_user),
):
    """Return a bounded queue projection without email content or evidence."""
    service = get_phishing_investigation_service()
    statuses = None
    if status:
        statuses = {item.strip() for item in status.split(",") if item.strip()}
        if not statuses or not statuses.issubset(service_module.QUEUE_STATUSES):
            raise HTTPException(status_code=422, detail="Unsupported case status filter")
    normalized_severity = severity.upper() if severity else None
    if normalized_severity and normalized_severity not in service_module.QUEUE_SEVERITIES:
        raise HTTPException(status_code=422, detail="Unsupported severity filter")
    if assigned_to and (unassigned or mine):
        raise HTTPException(status_code=422, detail="Assignment filters cannot be combined")
    if unassigned and mine:
        raise HTTPException(status_code=422, detail="My cases cannot be combined with unassigned")
    if created_from and created_to and created_from > created_to:
        raise HTTPException(status_code=422, detail="created_from must be before created_to")
    if sort_by not in service_module.QUEUE_SORT_FIELDS or sort_order not in {"asc", "desc"}:
        raise HTTPException(status_code=422, detail="Unsupported sort field or order")
    try:
        result = service.list_cases(
            page=page,
            page_size=page_size,
            statuses=statuses,
            severity=normalized_severity,
            assigned_to=assigned_to,
            unassigned=unassigned,
            mine=current_user if mine else None,
            created_from=created_from,
            created_to=created_to,
            sort_by=sort_by,
            sort_order=sort_order,
        )
        return {
            "success": True,
            "cases": result["items"],
            "page": page,
            "page_size": page_size,
            "total": result["total"],
            "total_pages": (result["total"] + page_size - 1) // page_size,
        }
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


def _resolve_active_assignee(assignee_id: Optional[str], current_user: dict) -> Optional[dict]:
    if assignee_id is None:
        return None
    candidate = None
    current_values = {str(current_user.get("id")), str(current_user.get("email"))}
    if assignee_id in current_values:
        candidate = current_user
    elif "@" in assignee_id:
        candidate = get_user_by_email(assignee_id)
    elif USE_DATABASE and get_collection:
        try:
            candidate = get_collection("users").find_one({"id": assignee_id}, {"password_hash": 0})
            if candidate and candidate.get("_id"):
                candidate["id"] = str(candidate["_id"])
        except Exception:
            candidate = None
    if not candidate or not candidate.get("is_active", True) or str(candidate.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=422, detail="Assignee must be an active analyst or admin")
    return candidate


@router.post("/investigations/{case_id}/assignment")
async def assign_phishing_investigation(
    case_id: str,
    request: PhishingCaseAssignmentRequest,
    current_user: dict = Depends(get_current_user),
):
    """Assign or unassign a case with an optimistic concurrency check."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for assignment")
    assignee = _resolve_active_assignee(request.assignee_id, current_user)
    try:
        case = get_phishing_investigation_service().assign(
            case_id, assignee, request.expected_assignment_version, current_user
        )
        return {"success": True, "case": case}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except StateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/investigations/{case_id}")
async def get_phishing_investigation(case_id: str, current_user: dict = Depends(get_current_user)):
    """Return one persisted investigation without exposing Mongo internals."""
    service = get_phishing_investigation_service()
    try:
        case = service.get(case_id)
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    return {"success": True, "case": case}


def _case_report_metadata(case: dict, case_id: str) -> tuple[dict, str]:
    report_id = (case.get("report") or {}).get("report_id") or case.get("report_id")
    if not report_id:
        raise HTTPException(status_code=404, detail="No report has been generated for this investigation")
    try:
        from services.incident_report_generator import get_incident_report_generator
    except ImportError:
        from backend.services.incident_report_generator import get_incident_report_generator
    generator = get_incident_report_generator()
    report = generator.get_report_by_id(report_id)
    if not report or report.get("threat_id") != case_id:
        raise HTTPException(status_code=404, detail="Report is not associated with this investigation")
    filepath = report.get("filepath")
    root = Path(generator.reports_dir).resolve()
    if not filepath:
        raise HTTPException(status_code=404, detail="Report file not found")
    candidate = Path(filepath).resolve()
    if root not in candidate.parents or candidate.name != str(report.get("filename") or "") or not candidate.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")
    return report, str(candidate)


@router.post("/investigations/{case_id}/report")
async def generate_phishing_investigation_report(case_id: str, current_user: dict = Depends(get_current_user)):
    """Generate or retry the shared PDF for a persisted investigation."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for report generation")
    try:
        case = await run_in_threadpool(get_phishing_investigation_service().generate_report, case_id, current_user)
        report = (case.get("report") or {}).copy()
        report.pop("error", None)
        return {"success": True, "case": case, "report": report}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Report generation failed; retry is available") from exc


@router.get("/investigations/{case_id}/report")
async def get_phishing_investigation_report(case_id: str, current_user: dict = Depends(get_current_user)):
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for report access")
    case = get_phishing_investigation_service().get(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    report, _ = _case_report_metadata(case, case_id)
    safe_report = {key: value for key, value in report.items() if key not in {"filepath"}}
    return {"success": True, "report": safe_report}


@router.get("/investigations/{case_id}/report/download")
async def download_phishing_investigation_report(case_id: str, current_user: dict = Depends(get_current_user)):
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for report access")
    case = get_phishing_investigation_service().get(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Investigation not found")
    report, filepath = _case_report_metadata(case, case_id)
    return FileResponse(path=filepath, media_type="application/pdf", filename=report["filename"])


@router.post("/investigations/{case_id}/decision")
async def decide_phishing_investigation(
    case_id: str,
    request: AnalystDecisionRequest,
    current_user: dict = Depends(get_current_user),
):
    """Persist analyst classification separately from response approval."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for analyst decisions")
    try:
        case = get_phishing_investigation_service().decide(case_id, request.decision, request.notes, current_user)
        return {"success": True, "case": case}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (StateConflict, PersistenceUnavailable) as exc:
        raise HTTPException(status_code=409 if isinstance(exc, StateConflict) else 503, detail=str(exc)) from exc


@router.post("/investigations/{case_id}/response/approval")
async def approve_phishing_response(
    case_id: str,
    request: ResponseApprovalRequest,
    current_user: dict = Depends(get_current_user),
):
    """Approve or reject a safe simulated response proposal."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for response approval")
    try:
        case = get_phishing_investigation_service().approve_response(case_id, request.approved, current_user, request.notes, request.expected_proposal_version)
        return {"success": True, "case": case}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (StateConflict, PersistenceUnavailable) as exc:
        raise HTTPException(status_code=409 if isinstance(exc, StateConflict) else 503, detail=str(exc)) from exc


@router.post("/investigations/{case_id}/response/execute")
async def execute_phishing_response(case_id: str, current_user: dict = Depends(get_current_user)):
    """Record completion of an explicitly approved, non-enforcing simulation."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required for response execution")
    try:
        case = get_phishing_investigation_service().execute_response(case_id, current_user)
        return {"success": True, "case": case}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (StateConflict, PersistenceUnavailable) as exc:
        raise HTTPException(status_code=409 if isinstance(exc, StateConflict) else 503, detail=str(exc)) from exc



@router.post("/investigations/{case_id}/assistant/runs", status_code=200)
async def start_phishing_investigation_agent(case_id: str, request: InvestigationAgentStartRequest, current_user: dict = Depends(get_current_user)):
    """Run the bounded read-only assistant; unavailable inference remains explicit."""
    try:
        agent = get_phishing_investigation_agent()
        run = agent.start(case_id, current_user, request.request_key)
        result = await run_in_threadpool(agent.run, run["run_id"], current_user)
        return {"success": True, "run": result}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Investigation not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except StateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/knowledge/phishing-runbooks/{runbook_id}/versions", status_code=201)
async def create_phishing_runbook_version(
    runbook_id: str,
    request: PhishingRunbookVersionRequest,
    current_user: dict = Depends(get_current_user),
):
    """Create a bounded draft. Actor, version, and approval state are server-owned."""
    if str(current_user.get("role", "user")) not in {"admin", "analyst"}:
        raise HTTPException(status_code=403, detail="Analyst or admin role required to create a runbook draft")
    try:
        record = get_phishing_knowledge_service().create_version(runbook_id, request.model_dump(), current_user)
        return {"success": True, "runbook": record}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except StateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/knowledge/phishing-runbooks/{runbook_id}/versions/{version}/publish")
async def publish_phishing_runbook_version(
    runbook_id: str,
    version: int,
    current_user: dict = Depends(get_current_user),
):
    """Publish through existing admin authorization; approved content is immutable."""
    if str(current_user.get("role", "user")) != "admin":
        raise HTTPException(status_code=403, detail="Admin role required to publish phishing knowledge")
    try:
        record = get_phishing_knowledge_service().publish(runbook_id, version, current_user)
        return {"success": True, "runbook": record}
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Runbook version not found") from exc
    except StateConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/investigations/assistant/runs/{run_id}")
async def get_phishing_investigation_agent_run(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": get_phishing_investigation_agent().get(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Assistant run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.get("/investigations/assistant/runs/{run_id}/citations/{runbook_id}/versions/{version}")
async def get_phishing_assistant_runbook_citation(
    run_id: str,
    runbook_id: str,
    version: int,
    current_user: dict = Depends(get_current_user),
):
    """Resolve only a historical runbook version actually cited by this run."""
    try:
        run = get_phishing_investigation_agent().get(run_id, current_user)
        cited = any(
            item.get("runbook_id") == runbook_id and int(item.get("version", 0)) == int(version)
            for item in (run.get("knowledge_citations") or [])
        )
        if not cited:
            raise HTTPException(status_code=404, detail="Runbook citation was not recorded for this assistant run")
        record = get_phishing_knowledge_service().resolve_historical(runbook_id, version, current_user)
        return {"success": True, "runbook": record}
    except HTTPException:
        raise
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Assistant run or cited runbook version not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/investigations/assistant/runs/{run_id}/cancel")
async def cancel_phishing_investigation_agent_run(run_id: str, current_user: dict = Depends(get_current_user)):
    try:
        return {"success": True, "run": get_phishing_investigation_agent().cancel(run_id, current_user)}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="Assistant run not found") from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except PersistenceUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

@router.post("/scan/batch")
async def scan_emails_batch(request: EmailScanBatchRequest, current_user: dict = Depends(get_current_user)):
    """
    Scan multiple emails in batch through the orchestrator pipeline.
    
    Each email goes through: Detection → Explainability → Response
    Returns aggregated results with summary statistics.
    """
    start_time = time.time()
    
    if not get_orchestrator_agent:
        raise HTTPException(status_code=503, detail="Orchestrator service not available")
    
    try:
        orchestrator = get_orchestrator_agent()
        results = []
        
        for email in request.emails:
            result = orchestrator.process_email(email.content, email.email_id)
            if email.sender:
                result['sender'] = email.sender
            if email.subject:
                result['subject'] = email.subject
            results.append(result)
        
        processing_time = (time.time() - start_time) * 1000
        
        # Summary statistics
        phishing_count = sum(
            1 for r in results 
            if r.get('pipeline_results', {}).get('detection', {}).get('is_phishing')
        )
        high_severity = sum(1 for r in results if r.get('severity') == 'HIGH')
        medium_severity = sum(1 for r in results if r.get('severity') == 'MEDIUM')
        
        return {
            "success": True,
            "summary": {
                "total_scanned": len(results),
                "phishing_detected": phishing_count,
                "safe_detected": len(results) - phishing_count,
                "high_severity": high_severity,
                "medium_severity": medium_severity,
                "low_severity": len(results) - high_severity - medium_severity
            },
            "results": results,
            "processing_time_ms": round(processing_time, 2)
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/scan/respond")
async def scan_and_respond(request: EmailScanRequest, current_user: dict = Depends(get_current_user)):
    """
    [DEPRECATED] Use /scan endpoint instead.
    
    The /scan endpoint now includes automatic response actions
    through the orchestrator pipeline.
    """
    # Redirect to main scan endpoint - orchestrator handles response
    return await scan_email(request, current_user)


@router.post("/scan/quick")
async def quick_scan(request: QuickScanRequest, current_user: dict = Depends(get_current_user)):
    """
    Quick detection-only scan without full pipeline.
    
    Uses only the Detection Agent for fast classification.
    Good for real-time typing feedback or bulk pre-screening.
    """
    if not get_detection_agent:
        raise HTTPException(status_code=503, detail="Detection agent not available")
    
    try:
        detection_agent = get_detection_agent()
        result = detection_agent.analyze(request.content)
        
        return {
            "success": True,
            "result": {
                "is_phishing": result.get('is_phishing'),
                "confidence": result.get('confidence'),
                "risk_score": result.get('risk_score'),
                "severity": result.get('severity'),
                "model_used": result.get('model_used')
            }
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/scan/explain")
async def scan_with_explanation(request: EmailScanRequest, current_user: dict = Depends(get_current_user)):
    """
    Scan with detailed explainability output.
    
    Returns Detection + Explainability results without response actions.
    Ideal for analyst review and investigation.
    """
    if not get_detection_agent or not get_explainability_agent:
        raise HTTPException(status_code=503, detail="Agent services not available")
    
    try:
        # Run detection
        detection_agent = get_detection_agent()
        detection_result = detection_agent.analyze(request.content, request.email_id)
        
        # Run explainability
        explainability_agent = get_explainability_agent()
        explain_result = explainability_agent.analyze(
            request.content, 
            detection_result['email_id'],
            detection_result
        )
        
        return {
            "success": True,
            "detection": detection_result,
            "explainability": explain_result
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/stats")
async def get_detection_stats():
    """
    Get comprehensive pipeline statistics.
    
    Returns metrics from all agents in the pipeline:
    - Orchestrator stats (total incidents, processing times)
    - Detection stats (scans, phishing rate)
    - Response stats (actions taken)
    """
    stats = {
        "orchestrator": {},
        "detection": {},
        "explainability": {},
        "response": {},
        "ml_service": {}
    }
    
    try:
        # Get orchestrator stats
        if get_orchestrator_agent:
            orchestrator = get_orchestrator_agent()
            stats["orchestrator"] = orchestrator.get_stats()
        
        # Get detection stats
        if get_detection_agent:
            detection = get_detection_agent()
            stats["detection"] = detection.get_stats()
        
        # Get explainability stats
        if get_explainability_agent:
            explainability = get_explainability_agent()
            stats["explainability"] = explainability.get_stats()
        
        # Get response stats
        if get_response_agent:
            response = get_response_agent()
            stats["response"] = response.get_stats()
        
        # Get ML service stats
        if get_phishing_service:
            service = get_phishing_service()
            stats["ml_service"] = service.get_stats()
        
        return {
            "success": True,
            "stats": stats
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/model/info")
async def get_model_info():
    """
    Get information about the loaded ML model.
    
    Returns model metadata, training statistics,
    and configuration.
    """
    try:
        service = get_phishing_service()
        return {
            "success": True,
            "model_info": service.get_model_info()
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/blocked-senders")
async def get_blocked_senders():
    """Get list of blocked email senders."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    return {
        "success": True,
        "blocked_senders": response.get_blocked_senders(),
        "count": len(response.get_blocked_senders())
    }


@router.post("/blocked-senders")
async def block_sender(email: str, reason: Optional[str] = None):
    """Add a sender to the block list."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    result = response._block_sender(email, {
        'action': 'block_sender',
        'status': 'pending'
    })
    
    return {
        "success": result.get('executed', False),
        "result": result
    }


@router.delete("/blocked-senders/{email}")
async def unblock_sender(email: str):
    """Remove a sender from the block list."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    success = response.unblock_sender(email)
    
    return {
        "success": success,
        "message": f"Sender {email} {'unblocked' if success else 'not found'}"
    }


@router.get("/quarantine")
async def get_quarantined_files():
    """Get list of quarantined files."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    files = response.get_quarantined_files()
    
    return {
        "success": True,
        "files": files,
        "count": len(files)
    }


@router.post("/quarantine/restore")
async def restore_from_quarantine(filename: str, destination: str):
    """Restore a file from quarantine."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    success = response.restore_from_quarantine(filename, destination)
    
    if not success:
        raise HTTPException(status_code=404, detail="File not found in quarantine")
    
    return {
        "success": True,
        "message": f"File {filename} restored to {destination}"
    }


@router.get("/response-history")
async def get_response_history(limit: int = Query(50, le=200)):
    """Get history of automated responses."""
    if not get_response_agent:
        raise HTTPException(status_code=503, detail="Response agent not available")
    
    response = get_response_agent()
    history = response.get_response_history(limit)
    
    return {
        "success": True,
        "history": history,
        "count": len(history)
    }


@router.post("/phishing/test-run")
async def run_phishing_test_batch(request: PhishingTestRunRequest = PhishingTestRunRequest()):
    """
    Run a phishing module test batch through the full production pipeline.

    This endpoint is intended for the Email Phishing page test-run button. It
    samples dataset emails, runs Detection -> Explainability -> Response through
    the orchestrator, persists scans/threats/activity logs, and generates
    incident reports for detected threats.
    """
    if not get_phishing_test_run_service:
        return _phishing_error_response(
            503,
            "PHISHING_TEST_RUN_SERVICE_UNAVAILABLE",
            "Phishing test-run service is not available",
            retryable=True,
        )

    try:
        service = get_phishing_test_run_service()
        return await run_in_threadpool(
            service.run_test_batch,
            count=request.count,
            include_legitimate=request.include_legitimate,
            seed=request.seed,
            scenario_id=request.scenario_id,
            scenario_version=request.scenario_version,
        )
    except PhishingTestRunBusyError as exc:
        status_context = {}
        try:
            status_context = get_phishing_test_run_service().get_operational_status()
        except Exception:
            status_context = {}
        return _phishing_error_response(
            409,
            "PHISHING_TEST_RUN_IN_PROGRESS",
            str(exc),
            retryable=True,
            context=status_context,
        )
    except ValueError as exc:
        return _phishing_error_response(
            400,
            "PHISHING_TEST_RUN_INVALID_REQUEST",
            str(exc),
            retryable=False,
        )
    except RuntimeError as exc:
        return _phishing_error_response(
            503,
            "PHISHING_TEST_RUN_UNAVAILABLE",
            str(exc),
            retryable=True,
        )
    except Exception as exc:
        return _phishing_error_response(
            500,
            "PHISHING_TEST_RUN_FAILED",
            str(exc) or "Phishing test run failed unexpectedly",
            retryable=True,
        )


@router.post("/phishing/test-run/start")
async def start_phishing_test_batch(
    request: PhishingTestRunRequest = PhishingTestRunRequest(),
    current_user: dict = Depends(get_current_user),
):
    """Queue one bounded phishing run so status polling remains responsive."""
    if not get_phishing_test_run_service:
        return _phishing_error_response(503, "PHISHING_TEST_RUN_SERVICE_UNAVAILABLE", "Phishing test-run service is not available", retryable=True)
    try:
        service = get_phishing_test_run_service()
        return service.start_test_batch(
            count=request.count,
            include_legitimate=request.include_legitimate,
            seed=request.seed,
            scenario_id=request.scenario_id,
            scenario_version=request.scenario_version,
        )
    except PhishingTestRunBusyError as exc:
        return _phishing_error_response(409, "PHISHING_TEST_RUN_IN_PROGRESS", str(exc), retryable=True)
    except ValueError as exc:
        return _phishing_error_response(400, "PHISHING_TEST_RUN_INVALID_REQUEST", str(exc), retryable=False)


@router.get("/phishing/test-run/status")
async def get_phishing_test_run_status(
    run_id: Optional[str] = Query(default=None),
    current_user: dict = Depends(get_current_user),
):
    """Return operational state for Email Phishing test runs."""
    if not get_phishing_test_run_service:
        return _phishing_error_response(
            503,
            "PHISHING_TEST_RUN_SERVICE_UNAVAILABLE",
            "Phishing test-run service is not available",
            retryable=True,
        )

    try:
        service = get_phishing_test_run_service()
        status = await run_in_threadpool(service.get_run_status, run_id)
        return {
            "success": True,
            "status": status,
        }
    except Exception as exc:
        logger.exception("Phishing test-run status failed", extra={"run_id": run_id})
        return _phishing_error_response(
            500,
            "PHISHING_TEST_RUN_STATUS_FAILED",
            "Unable to read phishing test-run status",
            retryable=True,
        )


@router.get("/phishing/test-run/{run_id}/events")
async def get_phishing_test_run_events(
    run_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Return the persisted, sanitized stage timeline for one run."""
    if not get_phishing_test_run_service:
        raise HTTPException(status_code=503, detail="Phishing test-run service not available")
    service = get_phishing_test_run_service()
    return {"success": True, "run_id": run_id, "events": await run_in_threadpool(service.get_run_events, run_id)}


@router.get("/phishing/dataset/status")
async def get_phishing_dataset_status():
    """Return metadata for the dataset used by Email Phishing test runs."""
    if not get_phishing_test_run_service:
        raise HTTPException(status_code=503, detail="Phishing test-run service not available")

    try:
        service = get_phishing_test_run_service()
        metadata = await run_in_threadpool(service.get_dataset_metadata)
        metadata["scenarios"] = service.get_scenario_catalog()
        return {
            "success": True,
            "dataset": metadata,
        }
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/phishing/review-queue")
async def get_phishing_review_queue(
    limit: int = Query(50, le=200),
    status: Optional[str] = Query(None, description="Filter by review status"),
    include_reviewed: bool = Query(False, description="Include already reviewed records"),
    current_user: dict = Depends(get_current_user),
):
    """Return phishing scans that need, or are ready for, analyst review."""
    if not get_phishing_review_service:
        raise HTTPException(status_code=503, detail="Phishing review service not available")

    try:
        service = get_phishing_review_service()
        result = await run_in_threadpool(
            service.list_review_queue,
            limit=limit,
            status=status,
            include_reviewed=include_reviewed,
        )
        return {
            "success": True,
            "items": result["items"],
            "count": len(result["items"]),
            "data_source": result.get("data_source", "empty"),
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.post("/phishing/review")
async def submit_phishing_review(request: PhishingReviewRequest, current_user: dict = Depends(get_current_user)):
    """Persist an analyst review verdict for a phishing scan/threat."""
    if not get_phishing_review_service:
        raise HTTPException(status_code=503, detail="Phishing review service not available")

    try:
        service = get_phishing_review_service()
        result = await run_in_threadpool(
            service.submit_review,
            scan_id=request.scan_id,
            verdict=request.verdict,
            analyst=current_user.get("email") or current_user.get("id") or "authenticated_analyst",
            notes=request.notes,
        )
        return {
            "success": True,
            "review": result,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


# =============================================================================
# INCIDENT MANAGEMENT ENDPOINTS
# =============================================================================

@router.get("/incidents")
async def get_incidents(limit: int = Query(20, le=100), current_user: dict = Depends(get_current_user)):
    """
    Get recent incidents from the orchestrator.
    
    Returns incidents tracked during email scanning operations.
    """
    if not get_orchestrator_agent:
        raise HTTPException(status_code=503, detail="Orchestrator not available")
    
    orchestrator = get_orchestrator_agent()
    incidents = orchestrator.get_recent_incidents(limit)
    
    return {
        "success": True,
        "incidents": incidents,
        "count": len(incidents)
    }


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str, current_user: dict = Depends(get_current_user)):
    """
    Get details of a specific incident.
    
    Returns full incident record including detection results and actions.
    """
    if not get_orchestrator_agent:
        raise HTTPException(status_code=503, detail="Orchestrator not available")
    
    orchestrator = get_orchestrator_agent()
    incident = orchestrator.get_incident(incident_id)
    
    if not incident:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    
    return {
        "success": True,
        "incident": incident
    }


@router.patch("/incidents/{incident_id}/state")
async def update_incident_state(incident_id: str, new_state: str, current_user: dict = Depends(get_current_user)):
    """
    Update an incident's lifecycle state.
    
    Valid states: detected, analyzing, responded, resolved, reported
    """
    if not get_orchestrator_agent:
        raise HTTPException(status_code=503, detail="Orchestrator not available")
    
    valid_states = ["detected", "analyzing", "responded", "resolved", "reported"]
    if new_state not in valid_states:
        raise HTTPException(
            status_code=400, 
            detail=f"Invalid state. Must be one of: {valid_states}"
        )
    
    orchestrator = get_orchestrator_agent()
    success = orchestrator.update_incident_state(incident_id, new_state)
    
    if not success:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    
    return {
        "success": True,
        "incident_id": incident_id,
        "new_state": new_state
    }


@router.get("/{threat_id}")
async def get_threat_details(threat_id: str, current_user: dict = Depends(get_current_user)):
    """
    Get detailed information about a specific threat.
    """
    # Try database first
    if USE_DATABASE and get_collection:
        try:
            collection = get_collection("threats")
            if collection is not None:
                threat = collection.find_one({"threat_id": threat_id})
                if threat:
                    return {
                        "success": True,
                        "threat": {
                            "id": threat.get("threat_id", str(threat.get("_id"))),
                            "scan_id": threat.get("scan_id"),
                            "threat_id": threat.get("threat_id", str(threat.get("_id"))),
                            "type": threat.get("threat_type", "Phishing"),
                            "severity": threat.get("severity", "MEDIUM"),
                            "confidence": threat.get("confidence", 0),
                            "status": threat.get("status", "active").title(),
                            "source": threat.get("email_sender", "unknown"),
                            "subject": threat.get("email_subject", "No subject"),
                            "recipient": threat.get("email_recipient", "unknown"),
                            "detected_at": threat.get("detected_at").isoformat() if threat.get("detected_at") else None,
                            "content_preview": threat.get("email_content_preview", ""),
                            "indicators": threat.get("indicators", {}),
                            "risk_factors": threat.get("risk_factors", []),
                            "action_taken": threat.get("action_taken"),
                            "actions": threat.get("response_actions") or threat.get("actions_taken", []),
                            "expected_label": threat.get("expected_label"),
                            "predicted_label": threat.get("predicted_label"),
                            "expected_is_phishing": threat.get("expected_is_phishing"),
                            "predicted_is_phishing": threat.get("predicted_is_phishing"),
                            "correct": threat.get("correct"),
                            "evaluation_outcome": threat.get("evaluation_outcome"),
                            "evaluation": threat.get("evaluation"),
                            "review_id": threat.get("review_id"),
                            "review_status": threat.get("review_status"),
                            "analyst_verdict": threat.get("analyst_verdict"),
                            "feedback_type": threat.get("feedback_type"),
                            "correct_label": threat.get("correct_label"),
                            "reviewed_by": threat.get("reviewed_by"),
                            "reviewed_at": _safe_iso(threat.get("reviewed_at")) if threat.get("reviewed_at") else None,
                            "review_notes": threat.get("review_notes"),
                            "lifecycle_state": threat.get("lifecycle_state"),
                            "lifecycle_trace": threat.get("lifecycle_trace"),
                            "response_summary": threat.get("response_summary"),
                            "response_details": threat.get("response_details", {}),
                            "report_id": threat.get("report_id"),
                            "report_status": threat.get("report_status"),
                            "resolved_by": threat.get("resolved_by"),
                            "resolution_notes": threat.get("resolution_notes"),
                            "recommendations": [
                                "Do not click any links in this email",
                                "Report to IT security team",
                                "Change passwords if credentials were entered"
                            ]
                        },
                        "data_source": "database"
                    }
        except Exception as e:
            print(f"Database error: {e}")

    if get_phishing_repository:
        try:
            threat = get_phishing_repository().get_threat(threat_id)
            if threat:
                return {
                    "success": True,
                    "threat": {
                        "id": threat.get("threat_id"),
                        "threat_id": threat.get("threat_id"),
                        "incident_id": threat.get("incident_id"),
                        "type": threat.get("threat_type", "Phishing"),
                        "severity": threat.get("severity", "MEDIUM"),
                        "confidence": threat.get("confidence", 0),
                        "status": str(threat.get("status", "active")).title(),
                        "source": threat.get("email_sender", "unknown"),
                        "subject": threat.get("email_subject", "No subject"),
                        "recipient": threat.get("email_recipient", "unknown"),
                        "detected_at": _safe_iso(threat.get("detected_at")),
                        "content_preview": threat.get("email_content_preview", ""),
                        "indicators": threat.get("indicators", {}),
                        "evidence": threat.get("evidence", []),
                        "risk_factors": threat.get("risk_factors", []),
                        "actions_taken": threat.get("actions_taken", []),
                        "action_taken": threat.get("action_taken"),
                        "actions": threat.get("response_actions") or threat.get("actions_taken", []),
                        "expected_label": threat.get("expected_label"),
                        "predicted_label": threat.get("predicted_label"),
                        "expected_is_phishing": threat.get("expected_is_phishing"),
                        "predicted_is_phishing": threat.get("predicted_is_phishing"),
                        "correct": threat.get("correct"),
                        "evaluation_outcome": threat.get("evaluation_outcome"),
                        "evaluation": threat.get("evaluation"),
                        "review_id": threat.get("review_id"),
                        "review_status": threat.get("review_status"),
                        "analyst_verdict": threat.get("analyst_verdict"),
                        "feedback_type": threat.get("feedback_type"),
                        "correct_label": threat.get("correct_label"),
                        "reviewed_by": threat.get("reviewed_by"),
                        "reviewed_at": _safe_iso(threat.get("reviewed_at")) if threat.get("reviewed_at") else None,
                        "review_notes": threat.get("review_notes"),
                        "lifecycle_state": threat.get("lifecycle_state"),
                        "lifecycle_trace": threat.get("lifecycle_trace"),
                        "response_summary": threat.get("response_summary"),
                        "response_details": threat.get("response_details", {}),
                        "report_id": threat.get("report_id"),
                        "report_status": threat.get("report_status"),
                        "recommendations": [
                            "Do not click any links in this email",
                            "Report to IT security team",
                            "Change passwords if credentials were entered"
                        ]
                    },
                    "data_source": "repository"
                }
        except Exception as e:
            print(f"Phishing repository threat detail error: {e}")

    raise HTTPException(status_code=404, detail=f"Threat {threat_id} was not found")

"""Run the ransomware detector through the supported Mongo import path.

Only inert command/behavior descriptions are submitted. The orchestrator's
response and alert logger are disabled for this isolated evaluation; detection
and explainability still run through the production path.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from pymongo import MongoClient

from backend.services import phishing_investigation_service as investigation_module
from backend.services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "test_cases" / "ransomware_synthetic_challenge.json"


def _config() -> tuple[str, str]:
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        raise RuntimeError("ACDS_MONGO_ACCEPTANCE must be 1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    prefix = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not prefix:
        raise RuntimeError("ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB are required")
    if prefix.lower() == "acds":
        raise RuntimeError("refusing application database prefix")
    return uri, prefix


def _triggered_rules(features: Dict[str, Any]) -> list[str]:
    return sorted(key for key, value in features.items() if key.endswith("_keywords") and value)


def main() -> None:
    challenge = json.loads(FIXTURE.read_text(encoding="utf-8"))
    uri, prefix = _config()
    db_name = f"acds_acceptance_{uuid.uuid4().hex[:20]}"
    client = MongoClient(uri, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000)
    client.admin.command("ping")
    client[db_name].command("listCollections")
    investigation_module.get_collection = lambda name: client[db_name][name]

    # Avoid the legacy orchestrator alert logger touching any configured
    # application database. Detection and explainability remain production.
    try:
        import agents.ransomware_orchestrator_agent as orchestrator_module
    except ImportError:
        import backend.agents.ransomware_orchestrator_agent as orchestrator_module
    orchestrator = orchestrator_module.RansomwareOrchestratorAgent()
    orchestrator._alert_agent = False
    orchestrator_module.get_ransomware_orchestrator_agent = lambda: orchestrator

    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    actor = {"id": "synthetic-ransomware-analyst", "email": "synthetic-ransomware@example.test", "role": "analyst"}
    observed = []
    for index, scenario in enumerate(challenge["scenarios"]):
        event_id = f"ransomware-challenge-{index}-{uuid.uuid4().hex[:8]}"
        payload = {
            "schema_version": "1.0",
            "import_id": f"ransomware-challenge-import-{index}-{uuid.uuid4().hex[:8]}",
            "source": "synthetic-ransomware-challenge",
            "provenance": {"dataset_id": challenge["dataset_id"], "scenario_id": scenario["scenario_id"]},
            "records": [{
                "source_record_id": f"ransomware-challenge-record-{index}",
                "event_id": event_id,
                "event_time": datetime(2026, 11, 6, 12, 30 + index, tzinfo=timezone.utc).isoformat(),
                "host_id": f"synthetic-host-{index}",
                "process_id": f"synthetic-process-{index}",
                "process_name": "telemetry-observation",
                "user": "synthetic-user@acme.test",
                "command": scenario["command"],
                "behavior": {"description": scenario["label"], "inert": True},
                "observed_evidence": [scenario["rationale"]]
            }]
        }
        imported, idempotent = service.import_batch(payload, actor, event_kind="ransomware_behavior")
        record = imported["records"][0]
        case = service.get(record.get("case_id")) if record.get("case_id") else None
        detection = (case or {}).get("detection") or {}
        evidence = (case or {}).get("evidence") or {}
        facts = evidence.get("observed_facts") or {}
        pipeline_trace = (case or {}).get("pipeline_trace") or {}
        pipeline_detection = (((pipeline_trace.get("pipeline_results") or {}).get("detection")) or {})
        detector_features = pipeline_detection.get("features") or {}
        observed_alert = bool(detection.get("is_ransomware"))
        observed.append({
            "scenario_id": scenario["scenario_id"],
            "expected_alert": scenario["expected_alert"],
            "observed_alert": observed_alert,
            "false_alert": observed_alert and not scenario["expected_alert"],
            "miss": (not observed_alert) and scenario["expected_alert"],
            "idempotent": idempotent,
            "case_id_present": bool(record.get("case_id")),
            "case_status": (case or {}).get("status"),
            "detection_mode": detection.get("mode"),
            "detector_version": detection.get("detector_version"),
            "risk_score": detection.get("risk_score"),
            "severity": detection.get("severity"),
            "triggered_rules": _triggered_rules(detector_features),
            "observed_facts": facts,
            "detector_features": detector_features,
            "case_evidence": evidence.get("items", []),
            "response_status": ((case or {}).get("response") or {}).get("status"),
            "response_pipeline_present": "response" in ((case or {}).get("evidence") or {}).get("pipeline", {}),
        })

    database = client[db_name]
    output = {
        "dataset_id": challenge["dataset_id"],
        "contract": "ransomware-telemetry-1.0",
        "state": "fresh authenticated isolated Mongo database; synthetic telemetry only",
        "database_prefix": "acds_acceptance_*",
        "results": observed,
        "false_alerts": sum(item["false_alert"] for item in observed),
        "misses": sum(item["miss"] for item in observed),
        "case_count": database["phishing_investigations"].count_documents({"case_type": "ransomware"}),
        "alert_logging_disabled_for_evaluation": True,
        "response_execution_enabled": False,
    }
    print(json.dumps(output, indent=2, default=str))
    client.close()


if __name__ == "__main__":
    main()

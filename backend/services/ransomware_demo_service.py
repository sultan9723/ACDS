"""Persisted, inert ransomware demonstration scenarios."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4

from bson import ObjectId

try:
    from database.connection import get_collection
except ImportError:
    from backend.database.connection import get_collection


SCENARIOS = {
    "ordinary-file-activity": {
        "scenario_id": "ordinary-file-activity",
        "version": "v1",
        "label": "Ordinary file activity",
        "description": "Benign backup and document activity represented as inert command descriptions.",
        "events": [
            {"event_id": "ordinary-001", "command": "backup-agent.exe --write snapshot manifest", "process_name": "backup-agent.exe"},
            {"event_id": "ordinary-002", "command": "office.exe --save quarterly-report.docx", "process_name": "office.exe"},
        ],
    },
    "suspicious-encryption-like-activity": {
        "scenario_id": "suspicious-encryption-like-activity",
        "version": "v1",
        "label": "Suspicious encryption-like activity",
        "description": "Ransomware-like command descriptions are analyzed as text only; no files are touched.",
        "events": [
            {"event_id": "suspicious-001", "command": "vssadmin delete shadows /all /quiet", "process_name": "vssadmin.exe"},
            {"event_id": "suspicious-002", "command": "powershell.exe -enc simulate mass encryption of files", "process_name": "powershell.exe"},
            {"event_id": "suspicious-003", "command": "cipher.exe /w:C:\\Users\\Public", "process_name": "cipher.exe"},
        ],
    },
}


def serialize_ransomware_demo_value(value: Any) -> Any:
    """Return JSON-safe demo data without exposing Mongo's internal _id."""
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {
            key: serialize_ransomware_demo_value(item)
            for key, item in value.items()
            if key != "_id"
        }
    if isinstance(value, (list, tuple)):
        return [serialize_ransomware_demo_value(item) for item in value]
    return value


class RansomwareDemoService:
    def __init__(self, orchestrator_factory, response_factory):
        self.orchestrator_factory = orchestrator_factory
        self.response_factory = response_factory

    @staticmethod
    def list_scenarios() -> List[Dict[str, Any]]:
        return [
            {k: v for k, v in scenario.items() if k != "events"} | {"event_count": len(scenario["events"])}
            for scenario in SCENARIOS.values()
        ]

    @staticmethod
    def _collection():
        collection = get_collection("ransomware_demo_runs")
        if collection is None:
            raise RuntimeError("Ransomware demo storage is unavailable")
        return collection

    def run(self, scenario_id: str, scenario_version: str, analyst: str) -> Dict[str, Any]:
        scenario = SCENARIOS.get(scenario_id)
        if not scenario or scenario["version"] != scenario_version:
            raise LookupError("Unknown ransomware demo scenario or version")
        run_id = f"RAN-DEMO-{uuid4().hex[:12].upper()}"
        events: List[Dict[str, Any]] = []
        for item in scenario["events"]:
            command_id = f"{run_id}-{item['event_id']}"
            result = self.orchestrator_factory().process_command(
                item["command"], command_id, "ACDS-DEMO-HOST"
            )
            result["event_id"] = item["event_id"]
            result["scenario_id"] = scenario_id
            result["scenario_version"] = scenario_version
            if self.response_factory:
                result["response_recommendations"] = self.response_factory().build_recommendations(result)
            events.append(result)

        detection_modes = [
            event.get("pipeline_results", {}).get("detection", {}).get("model_used")
            for event in events
        ]
        mode = "model" if detection_modes and all(item == "ml_model" for item in detection_modes) else "heuristic"
        response_metadata = {
            "execution_mode": "simulated",
            "status": "recommended",
            "safe_mode": True,
            "message": "Host isolation, process termination, and blocking are recommendations only.",
        }
        record = {
            "run_id": run_id,
            "scenario_id": scenario_id,
            "scenario_version": scenario_version,
            "scenario_label": scenario["label"],
            "description": scenario["description"],
            "created_at": datetime.now(timezone.utc).isoformat(),
            "created_by": analyst,
            "detection_mode": mode,
            "event_count": len(events),
            "alert_count": sum(1 for event in events if event.get("pipeline_results", {}).get("detection", {}).get("is_ransomware")),
            "response_metadata": response_metadata,
            "stage_results": [
                {"event_id": event["event_id"], "stages": event.get("pipeline_results", {})}
                for event in events
            ],
            "events": events,
        }
        self._collection().insert_one(record)
        return serialize_ransomware_demo_value(record)

    def get(self, run_id: str) -> Dict[str, Any]:
        record = self._collection().find_one({"run_id": run_id})
        if not record:
            raise LookupError("Ransomware demo run not found")
        return serialize_ransomware_demo_value(record)

    def list_runs(self, limit: int = 50) -> List[Dict[str, Any]]:
        cursor = self._collection().find({}).sort("created_at", -1).limit(limit)
        return [serialize_ransomware_demo_value(record) for record in cursor]

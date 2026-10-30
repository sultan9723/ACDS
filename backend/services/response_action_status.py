"""Canonical response-action status metadata shared by response paths."""

from typing import Any, Dict, Iterable, List

ACTION_STATUSES = {
    "proposed",
    "simulated",
    "logged_only",
    "executed_locally",
    "externally_verified",
    "failed",
    "unknown",
}
EXECUTION_MODES = {"recommendation", "simulation", "log_only", "local", "external", "unknown"}


def action_record(
    action: str,
    *,
    action_status: str = "unknown",
    execution_mode: str = "unknown",
    outcome: str = "unknown",
    evidence: str = "",
    details: str = "",
    timestamp: str = "",
    **extra: Any,
) -> Dict[str, Any]:
    """Build an explicit record without changing the legacy action fields."""
    status = action_status if action_status in ACTION_STATUSES else "unknown"
    mode = execution_mode if execution_mode in EXECUTION_MODES else "unknown"
    return {
        "action": str(action),
        "action_status": status,
        "execution_mode": mode,
        "outcome": outcome if outcome in {"succeeded", "failed", "not_executed", "unknown"} else "unknown",
        "evidence": evidence,
        "details": details,
        "timestamp": timestamp,
        **extra,
    }


def normalize_action_records(records: Iterable[Any]) -> List[Dict[str, Any]]:
    """Normalize new records and mark legacy strings/dicts as unknown evidence."""
    normalized: List[Dict[str, Any]] = []
    for item in records or []:
        if isinstance(item, str):
            normalized.append(action_record(item))
            continue
        if not isinstance(item, dict):
            continue
        action = item.get("action") or item.get("action_type") or item.get("label")
        if not action:
            continue
        record = dict(item)
        record["action"] = str(action)
        record["action_status"] = record.get("action_status") if record.get("action_status") in ACTION_STATUSES else "unknown"
        record["execution_mode"] = record.get("execution_mode") if record.get("execution_mode") in EXECUTION_MODES else "unknown"
        record.setdefault("outcome", "unknown")
        record.setdefault("evidence", "")
        normalized.append(record)
    return normalized

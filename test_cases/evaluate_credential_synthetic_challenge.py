"""Run the credential detector against the local synthetic challenge set.

This deliberately uses fresh in-memory collections per scenario so the
challenge is isolated from Mongo and runtime data.  Detection itself is the
production CredentialStuffingService; this script does not reimplement rules.
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List

from backend.services import credential_stuffing_service as detector_module


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "test_cases" / "credential_synthetic_challenge.json"


class MemoryCollection:
    """Small Mongo-shaped collection sufficient for this service evaluation."""

    def __init__(self) -> None:
        self.docs: List[Dict[str, Any]] = []

    def create_index(self, *_args, **_kwargs) -> None:
        return None

    def insert_one(self, document: Dict[str, Any]) -> None:
        self.docs.append(copy.deepcopy(document))

    def find_one(self, query: Dict[str, Any]) -> Dict[str, Any] | None:
        for document in self.docs:
            if _matches(document, query):
                return copy.deepcopy(document)
        return None

    def find(self, query: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
        return [copy.deepcopy(document) for document in self.docs if _matches(document, query)]


def _matches(document: Dict[str, Any], query: Dict[str, Any]) -> bool:
    for key, expected in query.items():
        if key == "$or":
            if not any(_matches(document, clause) for clause in expected):
                return False
            continue
        actual = document.get(key)
        if isinstance(expected, dict):
            if "$gte" in expected and (actual is None or actual < expected["$gte"]):
                return False
            if "$lte" in expected and (actual is None or actual > expected["$lte"]):
                return False
        elif actual != expected:
            return False
    return True


def _fresh_service() -> tuple[Any, Dict[str, MemoryCollection]]:
    collections: Dict[str, MemoryCollection] = {}

    def get_isolated_collection(name: str) -> MemoryCollection:
        return collections.setdefault(name, MemoryCollection())

    # The service resolves its database dependency at module scope.  Replace
    # only that lookup for this process; no production source or rules change.
    detector_module.get_collection = get_isolated_collection
    service = detector_module.CredentialStuffingService()
    return service, collections


def _rule_names(evidence: List[str]) -> List[str]:
    names = []
    for item in evidence:
        if not item.startswith("Rule engine:"):
            continue
        if "failed attempts in" in item:
            names.append("failed_attempts_from_ip")
        elif "targeted" in item and "unique usernames" in item:
            names.append("unique_usernames_from_ip")
        elif "received failed attempts from" in item:
            names.append("unique_ips_for_username")
        elif "attempts per minute" in item:
            names.append("attempts_per_minute")
        elif "Successful login occurred" in item:
            names.append("success_after_failures")
        elif "user agents" in item:
            names.append("user_agent_variation")
        elif "countries" in item:
            names.append("country_variation")
    return sorted(set(names))


def _run_events(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    service, collections = _fresh_service()
    results = [service.process_login_event(event) for event in events]
    alert_results = [result for result in results if result["alert_created"]]
    final = results[-1]
    return {
        "alert": bool(alert_results),
        "alert_count": len(alert_results),
        "triggered_rules": _rule_names(final["evidence"]),
        "final_risk_score": final["risk_score"],
        "final_features": final["features"],
        "detection_sources": sorted({result["detection_source"] for result in results}),
        "model_available": any(result["model_available"] for result in results),
        "stored_event_count": len(collections[detector_module.LOGIN_EVENTS_COLLECTION].docs),
        "evidence": final["evidence"],
    }


def _scenario_result(scenario: Dict[str, Any]) -> Dict[str, Any]:
    observed = _run_events(scenario["events"])
    expected_rules = sorted(scenario["expected_rules"])
    return {
        "scenario_id": scenario["scenario_id"],
        "label": scenario["label"],
        "expected": {"alert": scenario["expected_alert"], "rules": expected_rules},
        "observed": observed,
        "false_alert": observed["alert"] and not scenario["expected_alert"],
        "miss": (not observed["alert"]) and scenario["expected_alert"],
        "unexpected_rules": sorted(set(observed["triggered_rules"]) - set(expected_rules)),
        "missing_expected_rules": sorted(set(expected_rules) - set(observed["triggered_rules"])),
    }


def main() -> None:
    challenge = json.loads(FIXTURE.read_text(encoding="utf-8"))
    results = [_scenario_result(scenario) for scenario in challenge["scenarios"]]
    brute_force = next(item for item in challenge["scenarios"] if item["scenario_id"] == "repeated-failures-multiple-accounts")
    chronological = _run_events(brute_force["events"])
    reverse = _run_events(list(reversed(brute_force["events"])))
    replay = {
        "replay_id": "reverse-arrival-001",
        "input": "same event records in reverse arrival order",
        "chronological": chronological,
        "reverse": reverse,
        "alert_changed": chronological["alert"] != reverse["alert"],
        "risk_score_changed": chronological["final_risk_score"] != reverse["final_risk_score"],
        "interpretation": (
            "The streaming detector is arrival-order sensitive for this replay. "
            "This is recorded as a limitation; rules and thresholds were not changed."
            if chronological["alert"] != reverse["alert"] or chronological["final_risk_score"] != reverse["final_risk_score"]
            else "The replay produced the same alert and score."
        ),
    }
    all_results = results + [{"replay": replay}]
    print(json.dumps({
        "dataset_id": challenge["dataset_id"],
        "schema_version": challenge["schema_version"],
        "detector_version": detector_module.CREDENTIAL_DETECTOR_VERSION,
        "window_minutes": detector_module.WINDOW_MINUTES,
        "alert_threshold": 0.40,
        "state": "fresh in-memory collections per scenario; Mongo was not used",
        "results": all_results,
        "false_alerts": sum(item.get("false_alert", False) for item in results),
        "misses": sum(item.get("miss", False) for item in results),
    }, indent=2, default=str))


if __name__ == "__main__":
    main()

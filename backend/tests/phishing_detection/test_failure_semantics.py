"""A failed assessment must never be reported as a safe email or response."""

import json
from types import SimpleNamespace

import pytest

from agents import orchestrator_agent as orchestrator_module
from services.phishing_lifecycle import build_phishing_lifecycle_trace


@pytest.mark.parametrize("detection", [None, {}, {"status": "error", "is_phishing": False}])
def test_failed_detector_never_records_safe_incident(tmp_path, monkeypatch, detection):
    agent = orchestrator_module.OrchestratorAgent(str(tmp_path / "incidents.json"))
    detector = None if detection is None else SimpleNamespace(analyze=lambda *args: detection)
    monkeypatch.setattr(orchestrator_module, "get_detection_agent", lambda: detector)
    result = agent.process_email("An email requiring assessment")
    assert result["status"] == "error"
    assert result["lifecycle_state"] == "failed"
    assert agent.stats["safe_emails"] == 0
    assert json.loads((tmp_path / "incidents.json").read_text())["incidents"] == []


def test_error_trace_never_resolves_as_safe():
    trace = build_phishing_lifecycle_trace(
        {"status": "error", "error": "Detector unavailable"}, is_phishing=False
    )
    assert trace["state"] == "failed"
    assert trace["stages"][0]["status"] == "failed"
    assert not any(stage["state"] == "resolved" for stage in trace["stages"])


def test_narrative_messages_do_not_prove_response_execution():
    trace = build_phishing_lifecycle_trace(
        {"pipeline_results": {"detection": {"is_phishing": True}}},
        is_phishing=True, actions_taken=["Initiated detection analysis"],
    )
    assert trace["actions"] == []
    assert next(s for s in trace["stages"] if s["state"] == "responded")["status"] == "pending"


def test_valid_safe_assessment_still_resolves():
    trace = build_phishing_lifecycle_trace(
        {"pipeline_results": {"detection": {"is_phishing": False}}}, is_phishing=False
    )
    assert trace["state"] == "resolved"
    assert trace["stages"][0]["status"] == "completed"


def test_response_failure_does_not_become_completed():
    trace = build_phishing_lifecycle_trace(
        {"pipeline_results": {"detection": {"is_phishing": True},
                              "response": {"status": "error"}}}, is_phishing=True
    )
    assert trace["state"] == "failed"

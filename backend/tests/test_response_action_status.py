from services.response_action_status import normalize_action_records
from agents.malware_response_agent import MalwareResponseAgent
from agents.response_agent import ResponseAgent


def test_legacy_action_has_unknown_evidence():
    record = normalize_action_records(["quarantine_file"])[0]
    assert record["action_status"] == "unknown"
    assert record["execution_mode"] == "unknown"


def test_logged_notification_is_not_delivery():
    result = ResponseAgent()._notify_admin(
        {"id": "incident-1", "severity": "HIGH"},
        {"action": "notify_admin", "executed": False, "status": "pending", "details": "", "timestamp": ""},
    )
    assert result["action_status"] == "logged_only"
    assert result["execution_mode"] == "log_only"
    assert "delivered" not in result["details"].lower()
    assert "sent" not in result["details"].lower()


def test_malware_actions_are_explicitly_simulated_or_logged():
    result = MalwareResponseAgent().respond("incident-1", "sample-1", {"is_malware": True, "severity": "HIGH"})
    statuses = {item["action"]: item for item in result["action_records"]}
    assert statuses["quarantine_file"]["action_status"] == "simulated"
    assert statuses["block_indicator"]["action_status"] == "simulated"
    assert statuses["trigger_suricata_alert"]["action_status"] == "logged_only"


def test_failed_local_action_is_not_reported_as_executed():
    agent = ResponseAgent()
    agent._save_blocked_senders = lambda: False
    result = agent._block_sender("sender@example.com", {"action": "block_sender", "executed": False, "status": "pending", "details": "", "timestamp": ""})
    assert result["action_status"] == "failed"
    assert result["outcome"] == "failed"
    assert result["executed"] is False

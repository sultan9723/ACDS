"""Focused PDF content acceptance for isolated synthetic investigations."""

import re
import zlib
import base64
from pathlib import Path

from services.incident_report_generator import IncidentReportGenerator
from services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore


def _pdf_text(path):
    """Extract reportlab text streams without adding a PDF dependency."""
    path = Path(path)
    chunks = []
    for match in re.finditer(rb"stream\r?\n(.*?)~>endstream", path.read_bytes(), re.S):
        try:
            compressed = match.group(1) + b"~>"
            try:
                compressed = base64.a85decode(compressed, adobe=True)
            except ValueError:
                pass
            chunks.append(zlib.decompress(compressed).decode("latin-1"))
        except (ValueError, zlib.error):
            continue
    return "\n".join(chunks)


def _case(module, case_id, event_id, mode, evidence, decision, response):
    return {
        "case_id": case_id,
        "module": module,
        "event": {
            "event_id": event_id,
            "source": f"synthetic-{module}",
            "provenance": {"source": f"synthetic-{module}"},
            "subject": "Synthetic review subject",
            "sender": "sender@example.test",
            "content": "Synthetic body with no sensitive values.",
            "account": "synthetic-user@example.test",
            "source_ip": "203.0.113.10",
            "login_outcome": "failed",
            "command": "synthetic telemetry command",
            "host_id": "synthetic-host",
            "process_name": "synthetic-process",
            "filename": "synthetic-sample.bin",
            "file_hash": "a" * 64,
            "file_size": 128,
            "file_type": "metadata-only",
            "sample_id": "synthetic-sample",
        },
        "detection": {
            "status": "success",
            "mode": mode,
            "model_used": mode,
            "confidence": 0.91,
            "severity": "HIGH",
        },
        "evidence": {"items": [evidence], "iocs": {}, "keywords": {}},
        "decision_history": [{"decision": decision}],
        "response": {
            "status": response,
            "execution": None,
        },
        "status": "response_pending",
        "created_at": "2026-11-04T12:00:00+00:00",
        "updated_at": "2026-11-04T12:05:00+00:00",
    }


def test_four_module_reports_preserve_case_evidence_and_safe_response_language(tmp_path):
    generator = IncidentReportGenerator(str(tmp_path))
    cases = [
        _case("phishing", "case-phishing", "evt-phishing", "ml_model", "urgent link indicator", "true_positive", "proposed"),
        _case("credential_stuffing", "case-credential", "evt-credential", "rule_based", "12 failed logins in window", "suspicious_activity", "recommended"),
        _case("ransomware", "case-ransomware", "evt-ransomware", "rule_based", "shadow-copy deletion behavior", "true_positive", "proposed"),
        _case("malware", "case-malware", "evt-malware", "rule_based", "PE metadata indicator", "needs_review", "not_proposed"),
    ]

    for case in cases:
        module = case["module"]
        report = generator.generate_incident_report(
            {
                "threat_id": case["case_id"],
                "case_id": case["case_id"],
                "module": module,
                "type": module,
                "severity": case["detection"]["severity"],
                "confidence": case["detection"]["confidence"],
                "status": case["status"],
                "case_version": case["updated_at"],
                "analyst_decision": case["decision_history"][0]["decision"],
                "response_status": case["response"]["status"],
                "source": case["event"]["source"],
                "event_id": case["event"]["event_id"],
                "email_subject": case["event"]["subject"],
                "email_sender": case["event"]["sender"],
                "email_preview": case["event"]["content"],
                "account": case["event"]["account"],
                "source_ip": case["event"]["source_ip"],
                "login_outcome": case["event"]["login_outcome"],
                "command": case["event"]["command"],
                "command_id": case["event"]["event_id"],
                "source_host": case["event"]["host_id"],
                "process_name": case["event"]["process_name"],
                "filename": case["event"]["filename"],
                "file_hash": case["event"]["file_hash"],
                "file_size": case["event"]["file_size"],
                "file_type": case["event"]["file_type"],
                "sample_id": case["event"]["sample_id"],
            },
            {
                "detection": case["detection"],
                "explainability": {"evidence": case["evidence"]["items"]},
                "response": {"status": case["response"]["status"]},
            },
            report_id=f"RPT-{module.upper()}-{case['case_id']}",
        )
        text = _pdf_text(report.filepath)
        for expected in [
            case["case_id"],
            module,
            case["event"]["source"],
            case["event"]["event_id"],
            case["detection"]["mode"],
            case["evidence"]["items"][0],
            case["decision_history"][0]["decision"],
            case["response"]["status"],
            case["updated_at"],
        ]:
            assert expected in text, f"missing {expected!r} from {report.filepath}"
        assert "does not imply real" in text.lower()
        assert "enforcement" in text.lower()
        assert "SUPERSECRET" not in text


def test_shared_service_generates_from_persisted_synthetic_cases(tmp_path, monkeypatch):
    """Exercise the production association path, not only the PDF helper."""
    import services.incident_report_generator as report_module

    reports_dir = tmp_path / "reports"
    generator = IncidentReportGenerator(str(reports_dir))
    monkeypatch.setattr(report_module, "_report_generator", generator)
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    service = PhishingInvestigationService(store=store)
    actor = {"id": "synthetic-analyst", "email": "analyst@example.test", "role": "analyst"}

    cases = [
        _case("phishing", "persisted-phishing", "persisted-evt-phishing", "ml_model", "link evidence", "true_positive", "proposed"),
        _case("credential_stuffing", "persisted-credential", "persisted-evt-credential", "rule_based", "login evidence", "suspicious_activity", "recommended"),
        _case("ransomware", "persisted-ransomware", "persisted-evt-ransomware", "rule_based", "behavior evidence", "true_positive", "proposed"),
        _case("malware", "persisted-malware", "persisted-evt-malware", "rule_based", "metadata evidence", "needs_review", "not_proposed"),
    ]
    for case in cases:
        case["case_type"] = case["module"]
        store.save_new(case)
        updated = service.generate_report(case["case_id"], actor)
        reloaded = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local").get(case["case_id"])
        assert updated["report"]["status"] == "generated"
        assert reloaded["report"]["report_id"] == updated["report"]["report_id"]
        report_path = generator.get_report_filepath(updated["report"]["report_id"])
        text = _pdf_text(report_path)
        assert case["case_id"] in text
        assert case["event"]["event_id"] in text
        assert case["evidence"]["items"][0] in text
        assert "SUPERSECRET" not in text


def test_report_uses_recorded_simulated_action_outcomes(tmp_path):
    generator = IncidentReportGenerator(str(tmp_path))
    case = _case("phishing", "case-action", "evt-action", "heuristic", "recorded evidence", "true_positive", "simulated_completed")
    report = generator.generate_incident_report(
        {
            "threat_id": case["case_id"],
            "case_id": case["case_id"],
            "module": "phishing",
            "type": "phishing",
            "severity": "HIGH",
            "confidence": 0.9,
            "status": "response_completed",
            "case_version": case["updated_at"],
            "analyst_decision": "true_positive",
            "response_status": "simulated_completed",
            "action_records": [
                {
                    "status": "simulated_completed",
                    "execution_mode": "simulated",
                    "actions": [{"action": "email_quarantine"}, {"action": "sender_notification"}],
                }
            ],
            "source": case["event"]["source"],
            "event_id": case["event"]["event_id"],
            "email_subject": case["event"]["subject"],
            "email_sender": case["event"]["sender"],
        },
        {
            "detection": case["detection"],
            "explainability": {"evidence": case["evidence"]["items"]},
            "response": {"status": "simulated_completed"},
        },
        report_id="RPT-PHISHING-case-action",
    )
    text = _pdf_text(report.filepath).lower()
    assert "email quarantine" in text
    assert "sender notification" in text
    assert "simulated completed" in text
    assert "unknown (simulated)" not in text

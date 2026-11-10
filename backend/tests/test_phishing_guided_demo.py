import time

from backend.services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore
from backend.services.phishing_test_run_service import PhishingGuidedDemoService


ACTOR = {"id": "guided-analyst", "email": "guided@example.test", "role": "analyst"}


class FakeOrchestrator:
    class Detection:
        VERSION = "guided-test-detector"

    detection_agent = Detection()

    def process_email(self, content, email_id, include_response=False):
        phishing = "verify" in content.lower() or "password" in content.lower()
        return {
            "pipeline_results": {
                "detection": {
                    "status": "completed",
                    "is_phishing": phishing,
                    "confidence": 0.91 if phishing else 0.04,
                    "risk_score": 0.91 if phishing else 0.04,
                    "severity": "HIGH" if phishing else "LOW",
                    "model_used": False,
                },
                "explainability": {"explanation": "Synthetic guided evidence", "evidence": ["synthetic fixture"]},
            },
            "lifecycle_trace": {"execution_mode": "test"},
        }


def wait_for(service, run_id, predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        run = service.get(run_id, ACTOR)
        if predicate(run):
            return run
        time.sleep(0.02)
    raise AssertionError(f"guided demo did not reach expected state: {service.get(run_id, ACTOR)}")


def make_service(tmp_path):
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    investigations = PhishingInvestigationService(store=store, orchestrator_factory=FakeOrchestrator)
    investigations.generate_report = lambda case_id, actor: {
        "case": {**investigations.get(case_id), "report": {"status": "generated", "report_id": f"report-{case_id}", "case_version": 3}},
        "report_id": f"report-{case_id}",
    }
    return PhishingGuidedDemoService(investigations, pace_seconds=0.01, poll_seconds=0.01, human_timeout_seconds=2)


def test_guided_demo_pauses_for_two_human_gates_and_completes(tmp_path):
    service = make_service(tmp_path)
    started, idempotent = service.start("fixed-request", ACTOR)
    assert not idempotent
    waiting = wait_for(service, started["run_id"], lambda run: run["required_action"] == "record_true_positive_decision")
    case = service.investigations.get(waiting["case_id"])
    assert case["data_scope"] == "demo"
    assert case["detection"]["mode"] == "heuristic"
    service.investigations.decide(case["case_id"], "true_positive", "synthetic approval demo", ACTOR)
    waiting_approval = wait_for(service, started["run_id"], lambda run: run["required_action"] == "approve_simulated_response")
    case = service.investigations.get(waiting_approval["case_id"])
    service.investigations.approve_response(case["case_id"], True, ACTOR, expected_proposal_version=case["response"]["proposal_version"])
    completed = wait_for(service, started["run_id"], lambda run: run["status"] == "completed")
    assert completed["case_id"] == case["case_id"]
    assert completed["report_id"]
    final_case = service.investigations.get(case["case_id"])
    assert final_case["response"]["status"] == "simulated_completed"


def test_guided_demo_start_is_idempotent_and_active_slot_is_bounded(tmp_path):
    service = make_service(tmp_path)
    first, first_idempotent = service.start("same-request", ACTOR)
    second, second_idempotent = service.start("same-request", ACTOR)
    assert not first_idempotent
    assert second_idempotent
    assert second["run_id"] == first["run_id"]
    other_actor = {**ACTOR, "id": "other-analyst"}
    try:
        service.start("other-request", other_actor)
    except RuntimeError as exc:
        assert "active" in str(exc).lower()
    else:
        raise AssertionError("a second active guided demo was accepted")
    service.stop(first["run_id"], ACTOR)


def test_guided_demo_stop_preserves_case_and_reports_interrupted_state(tmp_path):
    service = make_service(tmp_path)
    started, _ = service.start("stop-request", ACTOR)
    waiting = wait_for(service, started["run_id"], lambda run: run.get("case_id"))
    stopped = service.stop(waiting["run_id"], ACTOR)
    assert stopped["status"] in {"stopping", "stopped"}
    final = wait_for(service, started["run_id"], lambda run: run["status"] == "stopped")
    assert final["case_id"]
    assert service.investigations.get(final["case_id"])
    try:
        raw = service.store.get(final["run_id"])
        service.store.update(final["run_id"], raw["worker_id"], {"current_stage": "forged_after_stop"})
    except RuntimeError:
        pass
    else:
        raise AssertionError("stopped worker was allowed to advance the run")

import pytest

from backend.services.phishing_investigation_agent import LocalInferenceProvider, PhishingInvestigationAgent
from backend.services.phishing_investigation_service import PhishingInvestigationStore
from backend.tests.test_phishing_investigation_agent import ACTOR, case_payload


def test_cancel_is_durable_and_external_provider_is_rejected(tmp_path):
    store = PhishingInvestigationStore(str(tmp_path / "cases.json"), persistence_mode="local")
    store.save_new(case_payload())
    agent = PhishingInvestigationAgent(store=store, provider=type("Provider", (), {"name": "fake", "version": "test", "complete": lambda *_args, **_kwargs: {}})())
    run = agent.start("case-agent-event-1", ACTOR, "cancel")
    requested = agent.cancel(run["run_id"], ACTOR)
    assert requested["cancel_requested"] is True
    assert agent.run(run["run_id"], ACTOR)["status"] == "cancelled"
    with pytest.raises(ValueError):
        LocalInferenceProvider("https://provider.example.test/infer")

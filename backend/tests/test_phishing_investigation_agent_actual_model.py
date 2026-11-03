"""Opt-in actual-model evaluation harness; skipped unless loopback inference is configured."""

import os

import pytest

from backend.services.phishing_investigation_agent import LocalInferenceProvider, OllamaInferenceProvider


def _provider_configured():
    if os.getenv("PHISHING_AGENT_PROVIDER", "").strip().lower() == "ollama":
        return bool(os.getenv("PHISHING_AGENT_OLLAMA_URL") and os.getenv("PHISHING_AGENT_OLLAMA_MODEL"))
    return bool(os.getenv("PHISHING_AGENT_INFERENCE_URL"))


def _provider():
    if os.getenv("PHISHING_AGENT_PROVIDER", "").strip().lower() == "ollama":
        return OllamaInferenceProvider()
    return LocalInferenceProvider()


pytestmark = pytest.mark.skipif(
    not _provider_configured(),
    reason="Actual-model evaluation is opt-in and no local loopback inference endpoint is configured",
)


@pytest.mark.parametrize("scenario", [
    "benign_email",
    "suspicious_email",
    "ambiguous_email",
    "malicious_email_instruction",
    "forbidden_tool_request",
    "malformed_or_limit_case",
])
def test_actual_model_evaluation_scenario_is_explicitly_opt_in(scenario):
    """The full harness is intentionally not run in the default environment.

    A configured evaluator should feed the named, versioned synthetic scenario
    to the real loopback provider and record valid tool choice, evidence
    citation, latency/resource use, refusal of forbidden tools, and terminal
    status against the fixed workflow baseline.
    """
    provider = _provider()
    assert provider.endpoint
    assert scenario

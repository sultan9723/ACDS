from services.phishing_dataset import PhishingDatasetLoader, SCENARIO_VERSION


def test_versioned_scenarios_are_repeatable():
    loader = PhishingDatasetLoader(dataset_path="missing-demo-dataset.json")
    first = loader.select_scenario("mixed_investigation", SCENARIO_VERSION)
    second = loader.select_scenario("mixed_investigation", SCENARIO_VERSION)
    assert first.metadata["sample_ids"] == second.metadata["sample_ids"]
    assert len(first.samples) == 6
    assert {sample["expected_label"] for sample in first.samples} == {"phishing", "legitimate"}


def test_unknown_scenario_version_is_rejected():
    loader = PhishingDatasetLoader(dataset_path="missing-demo-dataset.json")
    try:
        loader.select_scenario("phishing_examples", "99.0")
    except ValueError as exc:
        assert "version" in str(exc).lower()
    else:
        raise AssertionError("unsupported scenario version was accepted")

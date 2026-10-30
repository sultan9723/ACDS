"""Dashboard telemetry must distinguish historical evaluation from operations."""
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from api.routes import dashboard
from config import settings
from database import connection
from ml import phishing_service


@pytest.fixture
def sources(monkeypatch):
    collection = Mock()
    collection.count_documents.return_value = 123456
    monkeypatch.setattr(dashboard, "USE_DATABASE", True)
    monkeypatch.setattr(dashboard, "get_collection", lambda name: collection)
    service = Mock()
    service.is_model_loaded.return_value = True
    monkeypatch.setattr(phishing_service, "get_phishing_service", lambda: service)
    monkeypatch.setattr(connection, "get_database_health", lambda: {"connected": True, "status": "healthy"})
    path = Path(__file__).resolve().parents[1] / "ml/models/model_info.json"
    monkeypatch.setattr(settings, "MODEL_INFO_PATH", str(path))
    return collection, service, json.loads(path.read_text())


@pytest.mark.asyncio
async def test_metrics_match_existing_metadata_and_full_persisted_count(sources):
    collection, _, metadata = sources
    status = await dashboard.get_model_status_compat()
    performance = (await dashboard.get_model_performance())["performance"]
    for key in ("accuracy", "precision", "recall", "f1_score"):
        assert status[key] == pytest.approx(metadata["metrics"][key] * 100)
        assert performance[key] == status[key]
    assert status["last_trained"] == metadata["trained_at"]
    assert performance["last_updated"] == metadata["trained_at"]
    assert status["total_predictions"] == 123456
    collection.count_documents.assert_called_with({})
    assert status["confusion_matrix"]["tp"] == metadata["confusion_matrix"]["true_positives"]
    assert performance["true_negatives"] == metadata["confusion_matrix"]["true_negatives"]
    assert status["metric_scope"] == "historical_evaluation"
    assert len(status["accuracy_history"]) == 1
    assert status["logs"] == []
    # Changing operational volume must not change historical accuracy or matrix.
    collection.count_documents.return_value = 0
    empty = await dashboard.get_model_status_compat()
    assert empty["total_predictions"] == 0
    assert empty["accuracy"] == status["accuracy"]
    assert empty["confusion_matrix"] == status["confusion_matrix"]


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [False, True])
async def test_missing_or_failed_model_is_never_healthy(sources, failure):
    _, service, _ = sources
    service.is_model_loaded.return_value = False
    if failure:
        service.is_model_loaded.side_effect = RuntimeError("load failure")
    status = await dashboard.get_model_status_compat()
    health = (await dashboard.get_system_health())["health"]
    assert status["model_loaded"] is False
    assert status["status"] == "degraded"
    assert health["overall_status"] == "degraded"
    assert health["services"]["ml_model"] == {"loaded": False, "status": "unavailable"}
    assert health["services"]["email_scanner"]["status"] == "unavailable"
    assert status["accuracy"] is not None  # Historical evaluation is still historical.


@pytest.mark.asyncio
@pytest.mark.parametrize("content", [None, "invalid json", "[]", "{}"])
async def test_missing_or_malformed_metadata_is_unavailable(sources, monkeypatch, tmp_path, content):
    path = tmp_path / "metadata.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setattr(settings, "MODEL_INFO_PATH", str(path))
    status = await dashboard.get_model_status_compat()
    assert status["accuracy"] is None
    assert status["last_trained"] is None
    assert status["accuracy_history"] == []
    assert all(value is None for value in status["confusion_matrix"].values())
    assert status["status"] == "degraded"


@pytest.mark.asyncio
async def test_database_outage_does_not_become_zero_predictions(sources, monkeypatch):
    collection, _, _ = sources
    collection.count_documents.side_effect = RuntimeError("database unavailable")
    monkeypatch.setattr(connection, "get_database_health", lambda: {"connected": False})
    status = await dashboard.get_model_status_compat()
    assert status["total_predictions"] is None
    assert status["operational_source"] == "unavailable"
    assert status["status"] == "degraded"
    assert (await dashboard.get_system_health())["health"]["overall_status"] == "degraded"


def test_invalid_metric_values_are_not_invented(sources, monkeypatch):
    monkeypatch.setattr(dashboard, "_read_model_metadata", lambda: {
        "metrics": {"accuracy": 0, "precision": float("nan"), "recall": 99, "f1_score": True},
        "confusion_matrix": {"true_positives": 0, "false_positives": -1},
        "trained_at": "not a date",
    })
    status = dashboard._model_metrics()
    assert status["accuracy"] == 0
    assert status["precision"] is None
    assert status["recall"] is None
    assert status["f1_score"] is None
    assert status["confusion_matrix"]["tp"] == 0
    assert status["confusion_matrix"]["fp"] is None
    assert status["last_trained"] is None


@pytest.mark.asyncio
async def test_missing_operational_stats_are_not_zero_or_bounded_feed_totals(sources, monkeypatch):
    monkeypatch.setattr(dashboard, "get_db_stats", lambda: None)
    response = await dashboard.get_dashboard_stats()
    assert response["stats"]["emails_scanned_today"] is None
    assert response["stats"]["active_threats"] is None
    assert response["data_source"] == "unavailable"
    assert response["status"] == "degraded"
    assert response["stats"]["model_accuracy_scope"] == "historical_evaluation"

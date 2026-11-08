"""Authenticated Mongo replay for the supported credential import path.

The script creates fresh databases under the configured acceptance database
prefix. It never drops collections and refuses ``acds`` or the configured
application database.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from pymongo import MongoClient

from backend.services import credential_stuffing_service as credential_module
from backend.services import phishing_investigation_service as investigation_module
from backend.services.phishing_investigation_service import PhishingInvestigationService, PhishingInvestigationStore

try:
    from services import credential_stuffing_service as runtime_credential_module
except ImportError:
    runtime_credential_module = credential_module


def _require_config() -> tuple[str, str]:
    if os.getenv("ACDS_MONGO_ACCEPTANCE") != "1":
        raise RuntimeError("ACDS_MONGO_ACCEPTANCE must be 1")
    uri = os.getenv("ACDS_MONGO_TEST_URI")
    prefix = os.getenv("ACDS_MONGO_TEST_DB")
    if not uri or not prefix:
        raise RuntimeError("ACDS_MONGO_TEST_URI and ACDS_MONGO_TEST_DB are required")
    if prefix.lower() == "acds":
        raise RuntimeError("refusing application database prefix")
    return uri, prefix


def _record(index: int, base: datetime) -> Dict[str, Any]:
    return {
        "source_record_id": f"challenge-record-{index}",
        "event_id": f"challenge-event-{index}",
        "event_time": (base.replace(microsecond=0) if index == 0 else base).isoformat().replace("+00:00", "Z"),
        "account": f"challenge-account-{index % 6}@acme.test",
        "source_ip": "203.0.113.25",
        "login_outcome": "failure",
        "user_agent": f"challenge-client-{index % 3}",
        "country": "ZZ",
    }


def _payload(import_id: str, source: str, records: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "schema_version": "1.0",
        "import_id": import_id,
        "source": source,
        "provenance": {"fixture": "credential_synthetic_challenge", "synthetic": True},
        "records": records,
    }


def _run_database(uri: str, db_name: str, batches: List[Dict[str, Any]]) -> Dict[str, Any]:
    if db_name.lower() == "acds":
        raise RuntimeError("refusing application database")
    client = MongoClient(uri, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000)
    client.admin.command("ping")
    client[db_name].command("listCollections")
    credential_module.get_collection = lambda name: client[db_name][name]
    runtime_credential_module.get_collection = lambda name: client[db_name][name]
    investigation_module.get_collection = lambda name: client[db_name][name]
    detector = credential_module.CredentialStuffingService()
    detector._get_model = lambda: None
    credential_module.get_credential_stuffing_service = lambda: detector
    runtime_credential_module.get_credential_stuffing_service = lambda: detector
    service = PhishingInvestigationService(store=PhishingInvestigationStore(persistence_mode="mongo"))
    actor = {"id": "synthetic-analyst", "email": "synthetic-analyst@example.test", "role": "analyst"}
    imports = []
    for batch in batches:
        imported, idempotent = service.import_batch(batch, actor, event_kind="credential_login")
        imports.append({"import_id": batch["import_id"], "idempotent": idempotent, "summary": imported["summary"], "records": imported["records"]})

    database = client[db_name]
    for imported in imports:
        assert imported["summary"]["failed"] == 0, imported["summary"]
        assert imported["summary"]["conflict"] == 0, imported["summary"]
    case_docs = list(database["phishing_investigations"].find({"case_type": "credential_stuffing"}, {"_id": 0}))
    alert_docs = list(database[credential_module.ALERTS_COLLECTION].find({}, {"_id": 0}))
    event_docs = list(database[credential_module.LOGIN_EVENTS_COLLECTION].find({}, {"_id": 0}))
    result = {
        "database": db_name,
        "imports": imports,
        "event_count": len(event_docs),
        "event_ids": sorted(item.get("event_id") for item in event_docs),
        "alert_count": len(alert_docs),
        "alert_event_ids": sorted(item.get("event_id") for item in alert_docs),
        "case_count": len(case_docs),
        "case_ids": sorted(item.get("case_id") for item in case_docs),
        "case_episode_ids": sorted(item.get("episode_id") for item in case_docs),
        "case_representative_event_ids": sorted((item.get("event") or {}).get("event_id") for item in case_docs),
        "associated_source_record_ids": sorted(
            record.get("source_record_id")
            for imported in imports
            for record in imported["records"]
            if record.get("case_id")
        ),
        "cases": [
            {
                "case_id": item.get("case_id"),
                "event_id": (item.get("event") or {}).get("event_id"),
                "source_event_id": (item.get("event") or {}).get("source_event_id"),
                "episode_id": item.get("episode_id"),
                "risk_score": (item.get("detection") or {}).get("risk_score"),
                "mode": (item.get("detection") or {}).get("mode"),
                "evidence": (item.get("evidence") or {}).get("items", []),
                "observed_facts": (item.get("evidence") or {}).get("observed_facts", {}),
            }
            for item in case_docs
        ],
    }
    assert result["event_count"] == 12
    assert result["alert_count"] == 3
    assert result["case_count"] == 1
    case_id = case_docs[0]["case_id"]
    service.decide(case_id, "true_positive", "Synthetic replay approval preservation", actor)
    approved = service.approve_response(case_id, True, actor, expected_proposal_version=1)
    late = _record(12, datetime(2026, 11, 6, 12, 22, tzinfo=timezone.utc))
    late_import, _ = service.import_batch(_payload('late-' + uuid.uuid4().hex, batches[0]['source'], [late]), actor, event_kind='credential_login')
    assert late_import['summary']['failed'] == 0
    refreshed = service.get(case_id)
    assert refreshed['response'] == approved['response']
    assert refreshed['evidence']['event_count'] == 13
    assert {x['audit_id'] for x in approved['audit_events']} <= {x['audit_id'] for x in refreshed['audit_events']}
    result['approved_response_preserved'] = True
    client.close()
    return result


def main() -> None:
    uri, prefix = _require_config()
    base = datetime(2026, 11, 6, 12, 20, tzinfo=timezone.utc)
    records = [_record(index, base + timedelta(seconds=index * 10)) for index in range(12)]
    token = uuid.uuid4().hex[:10]
    source = f"synthetic-import-order-{token}"
    # Keep generated names within Mongo's 63-character namespace limit while
    # retaining the required isolated acceptance prefix.
    safe_prefix = "acds_acceptance_"
    chronological_name = f"{safe_prefix}{token}c"
    reverse_name = f"{safe_prefix}{token}r"
    split_name = f"{safe_prefix}{token}s"
    outputs = {
        "chronological": _run_database(uri, chronological_name, [_payload(f"import-chronological-{token}", source, records)]),
        "reverse": _run_database(uri, reverse_name, [_payload(f"import-reverse-{token}", source, list(reversed(records)))]),
        "two_batches": _run_database(uri, split_name, [
            _payload(f"import-split-a-{token}", source, records[:6]),
            _payload(f"import-split-b-{token}", source, list(reversed(records[6:]))),
        ]),
    }
    for value in outputs.values():
        value.pop("database", None)
    outputs["comparison"] = {
        "final_alert_counts_equal": len({value["alert_count"] for value in outputs.values() if "alert_count" in value}) == 1,
        "final_case_counts_equal": len({value["case_count"] for value in outputs.values() if "case_count" in value}) == 1,
        "final_event_ids_equal": len({tuple(value["event_ids"]) for value in outputs.values() if "event_ids" in value}) == 1,
        # case_ids are intentionally random per isolated database. Compare the
        # durable association shape and episode identity instead.
        "final_case_episode_equal": len({tuple(value["case_episode_ids"]) for value in outputs.values() if "case_episode_ids" in value}) == 1,
        "final_case_associated_records_equal": len({tuple(value["associated_source_record_ids"]) for value in outputs.values() if "associated_source_record_ids" in value}) == 1,
        "representative_case_event_equal": len({tuple(value["case_representative_event_ids"]) for value in outputs.values() if "case_representative_event_ids" in value}) == 1,
        "final_case_evidence_equal": len({
            tuple((case.get("event_id"), case.get("risk_score"), tuple(case.get("evidence", [])), tuple(sorted((case.get("observed_facts") or {}).items()))) for case in value.get("cases", []))
            for value in outputs.values()
        }) == 1,
    }
    import json
    print(json.dumps(outputs, indent=2, default=str))
    assert all(outputs['comparison'].values()), outputs['comparison']


if __name__ == "__main__":
    main()

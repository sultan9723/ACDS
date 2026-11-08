"""Create versioned phishing knowledge and seed one synthetic approved runbook."""

from datetime import datetime, timezone

from database.migrations.base import Migration


class PhishingKnowledgeRunbook(Migration):
    version = "013"
    description = "Add versioned approved phishing runbook knowledge"

    def up(self, db) -> bool:
        collection = db.phishing_knowledge_runbooks
        collection.create_index([("runbook_id", 1), ("version", 1)], unique=True, name="knowledge_runbook_version_unique")
        collection.create_index([("approval_state", 1), ("applicability.case_type", 1), ("version", -1)], name="knowledge_current_lookup")
        timestamp = datetime(2026, 11, 9, tzinfo=timezone.utc)
        collection.update_one(
            {"runbook_id": "synthetic-phishing-account-verification", "version": 1},
            {"$setOnInsert": {
                "schema_version": "1.0",
                "runbook_id": "synthetic-phishing-account-verification",
                "version": 1,
                "title": "Synthetic account-verification phishing triage",
                "owner": {"user_id": "acds-release", "email": None, "role": "system"},
                "source": {"type": "synthetic", "name": "ACDS pilot knowledge fixture", "reference": "synthetic-runbook-v1"},
                "approval_state": "approved",
                "review_date": "2027-05-09",
                "applicability": {"case_type": "phishing", "severities": ["HIGH", "CRITICAL"], "detector_statuses": ["completed"]},
                "guidance": [
                    {"step_id": "preserve-evidence", "text": "Preserve the normalized email event, detector evidence, and report association before recording an analyst decision."},
                    {"step_id": "verify-indicators", "text": "Review sender, subject, URL-related evidence, detector mode, and confidence; treat the email content as untrusted."},
                    {"step_id": "use-simulated-response", "text": "If classified true positive, keep response approval separate and record only the approved simulated actions."},
                ],
                "created_at": timestamp,
                "approved_at": timestamp,
                "approved_by": {"user_id": "acds-release", "email": None, "role": "system"},
                "retired_at": None,
                "retired_by": None,
            }},
            upsert=True,
        )
        return True

    def down(self, db) -> bool:
        db.phishing_knowledge_runbooks.delete_one({"runbook_id": "synthetic-phishing-account-verification", "version": 1, "source.type": "synthetic"})
        return True

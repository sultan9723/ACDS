"""Indexes for the versioned phishing investigation slice."""

from database.migrations.base import Migration


class PhishingInvestigationIndexes(Migration):
    version = "012"
    description = "Add idempotency and history indexes for phishing investigations"

    def up(self, db) -> bool:
        db.phishing_investigations.create_index("case_id", unique=True, name="investigation_case_id")
        db.phishing_investigations.create_index("event.event_id", unique=True, name="investigation_event_id")
        db.phishing_investigations.create_index([("updated_at", -1)], name="investigation_updated_at")
        db.phishing_investigation_audit.create_index([("timestamp", -1)], name="investigation_audit_timestamp")
        db.phishing_investigation_audit.create_index("case_id", name="investigation_audit_case_id")
        db.phishing_investigation_audit.create_index("correlation_id", name="investigation_audit_correlation_id")
        return True

    def down(self, db):
        for collection, names in {
            db.phishing_investigations: ["investigation_case_id", "investigation_event_id", "investigation_updated_at"],
            db.phishing_investigation_audit: ["investigation_audit_timestamp", "investigation_audit_case_id", "investigation_audit_correlation_id"],
        }.items():
            for name in names:
                try:
                    collection.drop_index(name)
                except Exception:
                    pass
        return True

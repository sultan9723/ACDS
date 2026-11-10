"""Add durable coordination indexes for the bounded phishing guided demo."""

from database.migrations.base import Migration


class PhishingGuidedDemo(Migration):
    version = "014"
    description = "Add phishing guided demo coordination indexes"

    def up(self, db) -> bool:
        runs = db.phishing_demo_runs
        runs.create_index("run_id", unique=True, name="phishing_demo_run_id")
        runs.create_index([("actor_id", 1), ("request_key", 1)], unique=True, name="phishing_demo_actor_request")
        runs.create_index("active_slot", unique=True, sparse=True, name="phishing_demo_active_slot")
        runs.create_index([("updated_at", -1)], name="phishing_demo_updated_at")
        db.phishing_investigations.create_index([("data_scope", 1), ("updated_at", -1)], name="investigation_scope_updated")
        db.phishing_investigation_imports.create_index([("data_scope", 1), ("updated_at", -1)], name="investigation_import_scope_updated")
        return True

    def down(self, db) -> bool:
        db.phishing_demo_runs.drop_index("phishing_demo_run_id")
        db.phishing_demo_runs.drop_index("phishing_demo_actor_request")
        db.phishing_demo_runs.drop_index("phishing_demo_active_slot")
        db.phishing_demo_runs.drop_index("phishing_demo_updated_at")
        db.phishing_investigations.drop_index("investigation_scope_updated")
        db.phishing_investigation_imports.drop_index("investigation_import_scope_updated")
        return True

try:
    from services.full_demo_service import FullDemoService, FULL_DEMO_COLLECTION, FULL_DEMO_ACTIVE_SLOT
except ImportError:
    from backend.services.full_demo_service import FullDemoService, FULL_DEMO_COLLECTION, FULL_DEMO_ACTIVE_SLOT


class _Store:
    is_durable = False

    def __init__(self):
        import threading

        self._lock = threading.RLock()
        self.data = {FULL_DEMO_COLLECTION: []}

    def _read_local(self):
        return self.data

    def _write_local(self, data):
        self.data = data


class _Investigations:
    def __init__(self):
        self.store = _Store()

    def get(self, case_id):
        return None


def _run(run_id, updated_at, status, active_slot=None):
    return {
        "run_id": run_id,
        "actor_id": "actor-1",
        "request_key": run_id,
        "updated_at": updated_at,
        "status": status,
        "stage": status,
        "terminal": False,
        "active_slot": active_slot,
        "modules": [],
    }


def test_stop_marks_orphaned_run_terminal_and_current_prefers_active_run():
    investigations = _Investigations()
    service = FullDemoService(investigation_service=investigations)
    investigations.store.data[FULL_DEMO_COLLECTION] = [
        _run("old", "2026-01-01T00:00:00+00:00", "completed"),
        _run("orphaned", "2026-01-02T00:00:00+00:00", "stopping", FULL_DEMO_ACTIVE_SLOT),
    ]
    actor = {"id": "actor-1", "role": "admin", "email": "admin@example.com"}

    assert service.current(actor)["run_id"] == "orphaned"
    stopped = service.stop("orphaned", actor)

    assert stopped["status"] == "stopped"
    assert stopped["terminal"] is True
    assert stopped["active_slot"] is None
    assert service.current(actor)["run_id"] == "orphaned"

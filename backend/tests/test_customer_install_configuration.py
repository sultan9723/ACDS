from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]


def test_compose_exposes_required_single_customer_settings_without_enforcement():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    assert "${DB_NAME:-acds}" in compose
    assert "${ACDS_BACKUP_DIR:-./backups}:/backups" in compose
    assert "BOOTSTRAP_ADMIN_ENABLED=${BOOTSTRAP_ADMIN_ENABLED:-false}" in compose
    assert "BOOTSTRAP_ADMIN_EMAIL=${BOOTSTRAP_ADMIN_EMAIL:-}" in compose
    assert "BOOTSTRAP_ADMIN_PASSWORD=${BOOTSTRAP_ADMIN_PASSWORD:-}" in compose
    assert "AUTO_QUARANTINE_ENABLED=${AUTO_QUARANTINE_ENABLED:-false}" in compose
    assert "AUTO_BLOCK_SENDER_ENABLED=${AUTO_BLOCK_SENDER_ENABLED:-false}" in compose
    assert "AUTO_NOTIFY_ADMIN_ENABLED=${AUTO_NOTIFY_ADMIN_ENABLED:-false}" in compose

    match = re.search(r"^  mongo:\n(?P<body>.*?)(?=^  [a-zA-Z0-9_-]+:|^volumes:)", compose, re.MULTILINE | re.DOTALL)
    assert match is not None
    mongo_block = match.group("body")
    assert "    ports:" not in mongo_block


def test_example_environment_names_persistent_backup_directory():
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    assert "ACDS_BACKUP_DIR=./backups" in example

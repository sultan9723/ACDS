"""Operational CLI for scoped phishing-data backup, validation and restore.

The CLI reads the configured Mongo URI from the environment/settings only;
credentials are never command-line arguments or printed. Backup acquires the
Mongo quiescence gate, waits for active imports/assistant runs to drain, and
releases the gate only after the export succeeds or fails visibly.
"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

from pymongo import MongoClient

try:
    from config.settings import DB_NAME, MONGO_URI
    from services.phishing_backup_restore import (
        BackupError,
        _validate_manifest,
        acquire_quiescence,
        create_mongo_backup,
        recover_quiescence,
        release_quiescence,
        restore_mongo_backup,
    )
except ImportError:
    from backend.config.settings import DB_NAME, MONGO_URI
    from backend.services.phishing_backup_restore import (
        BackupError,
        _validate_manifest,
        acquire_quiescence,
        create_mongo_backup,
        recover_quiescence,
        release_quiescence,
        restore_mongo_backup,
    )


def _client() -> MongoClient:
    # Settings loads the existing protected environment files. Do not echo
    # this URI or include it in any backup output.
    return MongoClient(MONGO_URI, serverSelectionTimeoutMS=3000, connectTimeoutMS=3000)


def _isolated_database(value: str) -> str:
    if not value or not value.startswith("acds_restore_"):
        raise argparse.ArgumentTypeError("restore database must be an explicit acds_restore_<name> database")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scoped phishing workflow backup/restore")
    commands = parser.add_subparsers(dest="command", required=True)

    backup = commands.add_parser("backup", help="quiesce and export phishing data and reports")
    backup.add_argument("--output", required=True, help="new backup directory")
    backup.add_argument("--reports-dir", default="reports", help="source report directory")
    backup.add_argument("--database", default=DB_NAME, help="source database; defaults to configured database")
    backup.add_argument("--quiesce-timeout", type=float, default=30.0, help="bounded drain timeout in seconds")

    validate = commands.add_parser("validate", help="validate manifest and artifact checksums")
    validate.add_argument("--backup-dir", required=True)

    restore = commands.add_parser("restore", help="restore into a new isolated database and report directory")
    restore.add_argument("--backup-dir", required=True)
    restore.add_argument("--database", required=True, type=_isolated_database)
    restore.add_argument("--reports-dir", required=True, help="new restore report directory")

    recover = commands.add_parser("recover-lock", help="explicitly recover a lock left by a crashed backup")
    recover.add_argument("--database", default=DB_NAME)
    recover.add_argument("--owner", required=True)
    recover.add_argument("--confirm-no-active-work", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "validate":
            manifest = _validate_manifest(Path(args.backup_dir).resolve())
            print(f"valid_backup=true collections={len(manifest.get('collections', {}))} reports={len(manifest.get('report_files', []))} consistency={manifest.get('consistency', {}).get('type')}")
            return 0

        client = _client()
        try:
            client[args.database].command("listCollections")
            if args.command == "recover-lock":
                result = recover_quiescence(
                    client,
                    args.database,
                    owner=args.owner,
                    confirm_no_active_work=args.confirm_no_active_work,
                )
                print(f"quiescence_recovered=true owner={result['owner']}")
                return 0
            if args.command == "backup":
                owner = f"backup-cli-{uuid.uuid4().hex}"
                acquire_quiescence(client, args.database, owner=owner, timeout_seconds=args.quiesce_timeout)
                try:
                    manifest = create_mongo_backup(
                        client,
                        args.database,
                        args.output,
                        args.reports_dir,
                        live_writes_quiesced=True,
                        quiescence_owner=owner,
                    )
                    print(f"backup_complete=true output={Path(args.output).resolve()} collections={len(manifest['collections'])} reports={len(manifest['report_files'])} consistency=quiesced_logical_snapshot")
                finally:
                    release_quiescence(client, args.database, owner=owner)
                return 0

            verification = restore_mongo_backup(client, args.backup_dir, args.database, args.reports_dir)
            if not verification.get("passed"):
                raise BackupError("Restored backup verification failed")
            print(f"restore_complete=true database={args.database} reports_dir={Path(args.reports_dir).resolve()} verified=true")
            return 0
        finally:
            client.close()
    except (BackupError, OSError, ValueError) as exc:
        print(f"backup_command_failed={type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        # Do not echo driver errors: connection diagnostics can contain URI
        # details. The type is enough to identify an operational failure.
        print(f"backup_command_failed={type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

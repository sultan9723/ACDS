"""Bounded local verification runner; reads Mongo credentials without printing them."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import quote
import uuid


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--seconds', type=int, default=180)
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command[:1] == ['--']:
        args.command = args.command[1:]
    if not args.command:
        parser.error('A Python script or -m command is required after --')
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    if not env.get('ACDS_MONGO_TEST_URI'):
        from dotenv import dotenv_values
        values = dotenv_values(root / '.env')
        username = values.get('MONGO_INITDB_ROOT_USERNAME')
        password = values.get('MONGO_INITDB_ROOT_PASSWORD')
        if not username or not password:
            raise SystemExit('Missing local Mongo root username/password settings')
        env['ACDS_MONGO_TEST_URI'] = 'mongodb://{}:{}@127.0.0.1:27017/?authSource=admin'.format(quote(username, safe=''), quote(password, safe=''))
    env.update(ACDS_MONGO_ACCEPTANCE='1', ACDS_MONGO_TEST_DB='acds_acceptance_' + uuid.uuid4().hex[:16], PYTHONPATH='backend;.', PYTHONDONTWRITEBYTECODE='1')
    start = time.monotonic()
    process = subprocess.Popen([sys.executable, *args.command], cwd=root, env=env)
    try:
        code = process.wait(timeout=args.seconds)
    except subprocess.TimeoutExpired:
        # Terminate only this runner's test process tree on Windows.
        subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'], check=False, capture_output=True)
        code = 124
    print(f'CLOSEOUT_EXIT={code} DURATION_SECONDS={time.monotonic()-start:.2f}', flush=True)
    raise SystemExit(code)


if __name__ == '__main__':
    main()

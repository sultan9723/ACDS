"""Recover the existing demo administrator using masked, terminal-only input.

Run inside the backend container: python scripts/demo_admin.py
Use --verify-only after a restart to confirm the same password still works.
No credentials or tokens are written to disk or printed.
"""

import argparse
import getpass
import json
import sys
import warnings
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.password_policy import validate_password_complexity
from api.routes.auth import hash_password, record_auth_audit_event
from database.connection import get_collection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    warnings.simplefilter('error', getpass.GetPassWarning)
    users = get_collection('users')
    if users is None:
        raise RuntimeError('MongoDB is unavailable; no changes made.')
    user = users.find_one({'email': 'demo@example.com'})
    if not user or user.get('role') != 'admin' or not user.get('is_active'):
        raise RuntimeError('Expected active demo administrator was not found.')
    password = getpass.getpass('Current password: ' if args.verify_only else 'New demo password: ')
    if not args.verify_only:
        validate_password_complexity(password)
        if len(password.encode('utf-8')) > 72:
            raise ValueError('Use at most 72 UTF-8 bytes for bcrypt.')
        if password != getpass.getpass('Confirm new password: '):
            raise ValueError('Passwords did not match; no changes made.')
        result = users.update_one({'_id': user['_id']}, {'$set': {
            'password_hash': hash_password(password),
            'password_changed_at': datetime.now(timezone.utc),
        }})
        if result.matched_count != 1:
            raise RuntimeError('Administrator update failed.')
        record_auth_audit_event(action='local_demo_password_recovery', success=True,
                                user=user, resource_type='user_password')
        print('Password saved in MongoDB. Checking normal HTTP login...')
    request = Request('http://127.0.0.1:8000/api/v1/auth/login',
                      data=json.dumps({'email': user['email'], 'password': password}).encode(),
                      headers={'Content-Type': 'application/json'}, method='POST')
    with urlopen(request, timeout=30) as response:
        payload = json.load(response)
    token = payload.get('access_token') or payload.get('token')
    if not token or not payload.get('success'):
        raise RuntimeError('Login did not return a successful authenticated session.')
    request = Request('http://127.0.0.1:8000/api/v1/auth/me',
                      headers={'Authorization': 'Bearer ' + token})
    with urlopen(request, timeout=30) as response:
        profile = json.load(response)['user']
    if profile.get('role') != 'admin' or profile.get('email') != user['email']:
        raise RuntimeError('Authenticated administrator profile mismatch.')
    evidence = {'checked_at': datetime.now(timezone.utc).isoformat(),
                'mode': 'verify-only' if args.verify_only else 'reset-and-verify',
                'login': 'PASS', 'administrator_profile': 'PASS'}
    Path('data/demo_login_verification.json').write_text(json.dumps(evidence, indent=2))
    print('PASS: HTTP login and authenticated administrator profile. No secrets saved.')


if __name__ == '__main__':
    try:
        main()
    except HTTPError as exc:
        print(f'Login verification failed: HTTP {exc.code}. No response body printed.', file=sys.stderr)
        sys.exit(1)
    except (ValueError, RuntimeError, getpass.GetPassWarning) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)

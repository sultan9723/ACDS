"""Recovery must validate before updating MongoDB and never expose credentials."""

import io
import json
from unittest.mock import Mock

import pytest

from scripts import demo_admin


@pytest.fixture
def recovery(monkeypatch, tmp_path):
    users = Mock()
    users.find_one.return_value = {
        '_id': 'demo-id', 'email': 'demo@example.com',
        'role': 'admin', 'is_active': True,
    }
    users.update_one.return_value.matched_count = 1
    monkeypatch.setattr(demo_admin, 'get_collection', lambda name: users)
    monkeypatch.setattr(demo_admin, 'record_auth_audit_event', Mock())
    monkeypatch.setattr(demo_admin.sys, 'argv', ['demo_admin.py'])
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'data').mkdir()
    return users, tmp_path


@pytest.mark.parametrize('entries', [
    ['weak'],
    ['ValidDemoPassword123!', 'DifferentPassword123!'],
    ['ValidDemoPassword123!' + 'x' * 60],
])
def test_invalid_password_never_updates_database(recovery, monkeypatch, entries):
    users, _ = recovery
    values = iter(entries)
    monkeypatch.setattr(demo_admin.getpass, 'getpass', lambda prompt: next(values))
    with pytest.raises(ValueError):
        demo_admin.main()
    users.update_one.assert_not_called()


@pytest.mark.parametrize('verify_only', [False, True])
def test_reset_and_verification_do_not_disclose_secrets(recovery, monkeypatch, capsys, verify_only):
    users, tmp_path = recovery
    password = 'ValidDemoPassword123!'
    token = 'test-token-never-log'
    monkeypatch.setattr(demo_admin.getpass, 'getpass', lambda prompt: password)
    if verify_only:
        monkeypatch.setattr(demo_admin.sys, 'argv', ['demo_admin.py', '--verify-only'])
    responses = iter([
        {'success': True, 'access_token': token},
        {'user': {'email': 'demo@example.com', 'role': 'admin'}},
    ])
    monkeypatch.setattr(demo_admin, 'urlopen',
                        lambda request, timeout: io.StringIO(json.dumps(next(responses))))
    demo_admin.main()
    if verify_only:
        users.update_one.assert_not_called()
    else:
        update = users.update_one.call_args.args[1]['$set']
        assert set(update) == {'password_hash', 'password_changed_at'}
        assert update['password_hash'].startswith('$2')
        assert update['password_hash'] != password
    evidence = (tmp_path / 'data/demo_login_verification.json').read_text()
    output = capsys.readouterr().out
    assert password not in evidence + output
    assert token not in evidence + output
    assert json.loads(evidence)['login'] == 'PASS'

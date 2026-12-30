"""control.py's checkEnvFilesAndValues leaves .env files holding secrets owner-only (0600)."""

import os
import stat
from types import SimpleNamespace

import control
import dotenv
import pytest

pytestmark = pytest.mark.skipif(os.name == 'nt', reason='POSIX file modes')


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def malcolm_dir(tmp_path, monkeypatch):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    for name, text in (
        ('auth.env.example', 'MALCOLM_USERNAME=\nMALCOLM_PASSWORD=\n'),
        ('netbox-secret.env.example', 'SECRET_KEY=xxxxxxxx\n'),
        ('nginx.env.example', 'NGINX_SSL=true\n'),
    ):
        (config_dir / name).write_text(text)
    monkeypatch.setattr(control, 'GetMalcolmPath', lambda: str(tmp_path))
    monkeypatch.setattr(control, 'dotenvImported', dotenv)
    monkeypatch.setattr(
        control,
        'args',
        SimpleNamespace(configDir=str(config_dir), noTmpDirOverride=True, verbose=0),
    )
    old_umask = os.umask(0o002)
    yield config_dir
    os.umask(old_umask)


def test_created_from_templates(malcolm_dir):
    control.checkEnvFilesAndValues()
    assert _mode(malcolm_dir / 'auth.env') == 0o600
    assert _mode(malcolm_dir / 'netbox-secret.env') == 0o600
    assert _mode(malcolm_dir / 'nginx.env') == 0o664


def test_existing_files_tightened(malcolm_dir):
    (malcolm_dir / 'auth.env').write_text('MALCOLM_USERNAME=analyst\nMALCOLM_PASSWORD=\n')
    (malcolm_dir / 'auth.env').chmod(0o644)
    (malcolm_dir / 'nginx.env').write_text('NGINX_SSL=true\n')
    (malcolm_dir / 'nginx.env').chmod(0o644)
    control.checkEnvFilesAndValues()
    assert _mode(malcolm_dir / 'auth.env') == 0o600
    assert _mode(malcolm_dir / 'nginx.env') == 0o644


def test_chmod_failure_only_warns(malcolm_dir, monkeypatch, caplog):
    def refuse(path):
        raise PermissionError(1, 'Operation not permitted', path)

    monkeypatch.setattr(control, 'secure_secret_env_file', refuse)
    control.checkEnvFilesAndValues()
    assert 'Unable to restrict auth.env' in caplog.text

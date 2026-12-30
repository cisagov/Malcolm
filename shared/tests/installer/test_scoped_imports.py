#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A settings file limited to one scope (--settings-scope auth or config) changes only that scope.

What's outside its scope comes from the existing configuration, so it's written back as it was and
provisioning acts on it (not on defaults): configuring with a config-scope file (e.g., just config)
keeps the authentication settings and the administrator account, and an auth-scope import (just
auth-setup) acts on the real run profile. And an administrator username that's only the setting's
default (e.g., from a settings file exported before authentication was part of the configuration)
doesn't rename the existing account.

These run install.py in a copy of scripts/ and config/, so nothing is written into the repository.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from scripts.installer.actions.auth_provisioning import provision_auth_files
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_auth import AuthPaths, admin_username, set_admin_credentials, sha512_crypt

REPO_ROOT = Path(__file__).resolve().parents[3]
PASSWORD = 'M@lc0lm!'

@pytest.fixture
def malcolm_copy(tmp_path):
    root = tmp_path / 'Malcolm'
    root.mkdir()
    shutil.copytree(REPO_ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'), symlinks=True)
    shutil.copytree(REPO_ROOT / 'config', root / 'config', ignore=shutil.ignore_patterns('*.env'))
    shutil.copy(REPO_ROOT / 'docker-compose.yml', root / 'docker-compose.yml')
    # certificates are already there (placeholders), so provisioning doesn't spend its time on OpenSSL
    for relative in (
        'nginx/certs/cert.pem',
        'nginx/certs/key.pem',
        'nginx/certs/dhparam.pem',
        'logstash/certs/ca.crt',
        'logstash/certs/ca.key',
        'logstash/certs/server.crt',
        'logstash/certs/server.key',
        'filebeat/certs/ca.crt',
        'filebeat/certs/client.crt',
        'filebeat/certs/client.key',
    ):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text('placeholder\n')
    return root


def _install(root, *args):
    """Run install.py on the copy, with nothing from the caller's environment pointing elsewhere."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('MALCOLM_')}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    config_dir = str(root / 'config')
    result = subprocess.run(
        [sys.executable, str(root / 'scripts' / 'install.py'), '--non-interactive', '--compose-file']
        + [str(root / 'docker-compose.yml'), '--environment-dir-output', config_dir, *args],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout + result.stderr


def _export(root, tmp_path, name, *args):
    path = tmp_path / name
    output = _install(
        root, '--dry-run', '--environment-dir-input', str(root / 'config'), '--export-malcolm-config-file', str(path), *args
    )
    if 'config' in args:
        # a config-scope export doesn't warn about authentication either
        assert 'No administrator account is configured' not in output
    return path


def _import(root, path, changes, *args):
    data = json.loads(path.read_text())
    data['configuration'].update(changes)
    path.write_text(json.dumps(data))
    return _install(root, '--import-malcolm-config-file', str(path), *args)


def _env(root, file_name, variable):
    for line in (root / 'config' / file_name).read_text().splitlines():
        if line.startswith(f'{variable}='):
            return line.split('=', 1)[1]
    return None


def _account(root):
    username, password_hash = (root / 'nginx' / 'htpasswd').read_text().strip().split(':', 1)
    salt = password_hash.split('$')[2]
    return username, sha512_crypt(PASSWORD, salt) == password_hash


def _set_up_keycloak(root, tmp_path):
    # a full configuration without an administrator account is saved, with a warning
    assert 'No administrator account is configured' in _install(root, '--configure', '--defaults')
    auth_file = _export(root, tmp_path, 'auth.json', '--auth', '--settings-scope', 'auth')
    _import(
        root,
        auth_file,
        {
            'authMode': 'keycloak',
            'authAdminUsername': 'maltest',
            'authAdminPassword': PASSWORD,
            'authKeycloakUrl': 'https://malcolm.example.org/keycloak',
            'authArkimePasswordSecret': 'Malcolm',
        },
        '--auth',
        '--settings-scope',
        'auth',
    )
    assert _env(root, 'auth-common.env', 'NGINX_AUTH_MODE') == 'keycloak'
    assert _account(root) == ('maltest', True)


def test_a_config_scope_import_keeps_authentication(malcolm_copy, tmp_path):
    root = malcolm_copy
    _set_up_keycloak(root, tmp_path)

    # what just config does: export the defaults, change some settings, import the config scope
    config_file = _export(root, tmp_path, 'config.json', '--configure', '--defaults', '--settings-scope', 'config')
    assert not [key for key in json.loads(config_file.read_text())['configuration'] if key.startswith('auth')]
    output = _import(root, config_file, {'dashboardsDarkMode': False}, '--configure', '--settings-scope', 'config')

    assert "Settings the imported file doesn't set keep their values from the existing configuration" in output
    # nothing contradicting that, and no warning about authentication, which this run leaves alone
    assert 'Skipping load of existing .env files' not in output
    assert 'No administrator account is configured' not in output
    assert _env(root, 'dashboards-helper.env', 'DASHBOARDS_DARKMODE') == 'false'
    assert _env(root, 'auth-common.env', 'NGINX_AUTH_MODE') == 'keycloak'
    assert _env(root, 'keycloak.env', 'KEYCLOAK_AUTH_URL') == 'https://malcolm.example.org/keycloak'
    assert _env(root, 'arkime-secret.env', 'ARKIME_PASSWORD_SECRET') == 'Malcolm'
    assert _account(root) == ('maltest', True)


def test_an_auth_scope_import_acts_on_the_real_configuration(malcolm_copy, tmp_path):
    # a Hedgehog turned standalone through an auth-scope file: provisioning has to know it's a
    #   Hedgehog (a config setting) to write the standalone placeholders
    root = malcolm_copy
    _install(root, '--configure', '--defaults')
    process_env = root / 'config' / 'process.env'
    process_env.write_text(process_env.read_text().replace('MALCOLM_PROFILE=malcolm', 'MALCOLM_PROFILE=hedgehog'))

    auth_file = _export(root, tmp_path, 'auth.json', '--auth', '--settings-scope', 'auth')
    _import(root, auth_file, {'filebeatMainLogs': False}, '--auth', '--settings-scope', 'auth')

    assert _env(root, 'process.env', 'MALCOLM_PROFILE') == 'hedgehog'
    assert _env(root, 'filebeat.env', 'FILEBEAT_MAIN_LOGS') == 'false'
    # --auth doesn't write OPENSEARCH_URL (a config setting); only the standalone step clears it,
    #   and it runs only when provisioning sees the Hedgehog profile
    assert _env(root, 'opensearch.env', 'OPENSEARCH_URL') == ''


def test_a_default_username_keeps_the_account(tmp_path):
    # e.g., a settings file that doesn't name the administrator: the account isn't renamed to the default
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    paths = AuthPaths(malcolm_path=str(tmp_path), config_dir=str(config_dir))
    set_admin_credentials(paths, 'maltest', password=PASSWORD)

    cfg = MalcolmConfig()
    cfg.generate_env_files(str(config_dir))
    set_admin_credentials(paths, 'maltest', password=PASSWORD)  # generate_env_files wrote the default
    provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    assert admin_username(paths) == 'maltest'

    # a username that is given still renames it
    from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME

    cfg.set_value(KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME, 'analyst')
    provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    assert admin_username(paths) == 'analyst'


# ---------------------------------------------------------------------------------------------
# full-scope imports: what the file doesn't set keeps its value too


def _without_auth(path):
    """The file as an older Malcolm would have exported it: no authentication settings."""
    data = json.loads(path.read_text())
    data['configuration'] = {key: value for key, value in data['configuration'].items() if not key.startswith('auth')}
    data.pop('raw', None)
    path.write_text(json.dumps(data))
    return path


def test_a_file_without_authentication_keeps_it(malcolm_copy, tmp_path):
    root = malcolm_copy
    _set_up_keycloak(root, tmp_path)

    old_file = _without_auth(_export(root, tmp_path, 'old.json', '--configure', '--defaults'))
    output = _import(root, old_file, {'dashboardsDarkMode': False}, '--configure')

    assert "Settings the imported file doesn't set keep their values from the existing configuration" in output
    assert _env(root, 'dashboards-helper.env', 'DASHBOARDS_DARKMODE') == 'false'
    assert _env(root, 'auth-common.env', 'NGINX_AUTH_MODE') == 'keycloak'
    assert _env(root, 'keycloak.env', 'KEYCLOAK_AUTH_URL') == 'https://malcolm.example.org/keycloak'
    assert _env(root, 'arkime-secret.env', 'ARKIME_PASSWORD_SECRET') == 'Malcolm'
    assert _account(root) == ('maltest', True)


def test_what_the_file_sets_still_wins(malcolm_copy, tmp_path):
    root = malcolm_copy
    _set_up_keycloak(root, tmp_path)
    complete = _export(root, tmp_path, 'complete.json', '--configure')
    _import(root, complete, {'authMode': 'basic'}, '--configure')
    assert _env(root, 'auth-common.env', 'NGINX_AUTH_MODE') == 'basic'


def test_into_an_empty_configuration_it_uses_the_defaults(malcolm_copy, tmp_path):
    root = malcolm_copy
    # a file with no authentication settings, applied where there's no configuration yet
    settings_file = tmp_path / 'old.json'
    settings_file.write_text(json.dumps({'metadata': {'format_version': 1}, 'configuration': {'dashboardsDarkMode': False}}))
    output = _install(root, '--configure', '--import-malcolm-config-file', str(settings_file))
    assert "aren't in the settings file, so they use their defaults" in output
    assert _env(root, 'dashboards-helper.env', 'DASHBOARDS_DARKMODE') == 'false'
    assert _env(root, 'auth-common.env', 'NGINX_AUTH_MODE') == 'basic'

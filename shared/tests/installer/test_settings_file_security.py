#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Settings file exports and imports: password encryption, scopes (all / auth / config), and the
identity files an encrypted export carries."""

import base64
import json
import re
import os
import stat
from unittest import mock

import pytest

from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.utils import settings_crypto, settings_file_handler
from scripts.installer.utils.identity_files import collect_identity, restore_identity
from scripts.installer.utils.settings_crypto import (
    SettingsDecryptionError,
    cryptography_available,
    decrypt_settings,
    encrypt_settings,
    is_encrypted_settings,
)
from scripts.installer.utils.settings_file_handler import SettingsFileHandler
from scripts.installer.utils.settings_scope import (
    SettingsScope,
    env_var_is_auth,
    filter_env_text,
    item_in_scope,
)

needs_cryptography = pytest.mark.skipif(not cryptography_available(), reason='cryptography not installed')

PASSWORD = 'correct horse battery staple'


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# ---------------------------------------------------------------------------------------------
# encryption


@needs_cryptography
def test_encrypt_round_trip():
    settings = {'configuration': {'authMode': 'keycloak'}, 'raw': {'auth.env': 'abc'}}
    envelope = encrypt_settings(settings, PASSWORD)
    assert is_encrypted_settings(envelope)
    assert 'keycloak' not in json.dumps(envelope)
    assert decrypt_settings(envelope, PASSWORD) == settings


@needs_cryptography
def test_wrong_password_and_tampering():
    envelope = encrypt_settings({'configuration': {}}, PASSWORD)
    with pytest.raises(SettingsDecryptionError):
        decrypt_settings(envelope, 'nope')
    tampered = dict(envelope, kdf=dict(envelope['kdf'], n=2**14))  # header is authenticated too
    with pytest.raises((SettingsDecryptionError, ValueError)):
        decrypt_settings(tampered, PASSWORD)
    with pytest.raises(ValueError):
        decrypt_settings(envelope, None)


def test_without_cryptography():
    with mock.patch.object(settings_crypto, 'cryptography_available', return_value=False):
        with pytest.raises(RuntimeError):
            encrypt_settings({'configuration': {}}, PASSWORD)
        envelope = {settings_crypto.ENVELOPE_KEY: 1, 'cipher': 'AES-256-GCM', 'kdf': {'name': 'scrypt'}}
        with pytest.raises(RuntimeError):
            decrypt_settings(envelope, PASSWORD)


# ---------------------------------------------------------------------------------------------
# scopes


def test_item_scopes():
    auth_keys = ('authMode', 'authAdminUsername', 'authArkimePasswordSecret', 'netboxToken', 'opensearchPrimaryPassword')
    for key in auth_keys:
        assert item_in_scope(key, SettingsScope.AUTH) and not item_in_scope(key, SettingsScope.CONFIG), key
    for key in ('netboxMode', 'pcapNodeName', 'fileCarveHttpServeEncryptKey'):
        assert item_in_scope(key, SettingsScope.CONFIG) and not item_in_scope(key, SettingsScope.AUTH), key
    assert item_in_scope('authMode', SettingsScope.ALL) and item_in_scope('netboxMode', SettingsScope.ALL)


def test_env_variable_scopes():
    mapper = MalcolmConfig().get_env_mapper()
    assert env_var_is_auth('auth-common.env', 'NGINX_AUTH_MODE', mapper)
    assert env_var_is_auth('nginx.env', 'NGINX_LDAP_TLS_STUNNEL', mapper)
    assert not env_var_is_auth('nginx.env', 'NGINX_SSL', mapper)
    # unmapped variables in secret files are generated secrets
    assert env_var_is_auth('postgres.env', 'POSTGRES_PASSWORD', mapper)
    # a mapped variable follows its setting, even in a secret file
    assert not env_var_is_auth('filescan-secret.env', 'FILESCAN_HTTP_SERVER_KEY', mapper)


def test_filter_env_text():
    mapper = MalcolmConfig().get_env_mapper()
    text = '# HTTPS\nNGINX_SSL=true\n\n# LDAP\nNGINX_LDAP_TLS_STUNNEL=false\n'
    auth_only = filter_env_text(text, 'nginx.env', SettingsScope.AUTH, mapper)
    assert auth_only == '# HTTPS\n\n# LDAP\nNGINX_LDAP_TLS_STUNNEL=false\n'
    assert filter_env_text(text, 'nginx.env', SettingsScope.CONFIG, mapper) == '# HTTPS\nNGINX_SSL=true\n\n# LDAP\n'
    assert filter_env_text(text, 'nginx.env', SettingsScope.ALL, mapper) == text
    assert filter_env_text('# only comments\n', 'nginx.env', SettingsScope.AUTH, mapper) is None


# ---------------------------------------------------------------------------------------------
# saving and loading


@pytest.fixture
def malcolm_dir(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    cfg = MalcolmConfig()
    cfg.set_value('authMode', 'keycloak')
    cfg.set_value('authKeycloakUrl', 'https://sso.example.org')
    cfg.set_value('authKeycloakClientSecret', 'client-secret')
    cfg.set_value('pcapNodeName', 'sensor-7')
    cfg.generate_env_files(str(config_dir))
    for relative, content in (
        ('nginx/htpasswd', 'analyst:$6$salt$hash\n'),
        ('nginx/certs/key.pem', 'KEY'),
        ('nginx/certs/cert.pem', 'CERT'),
        ('logstash/certs/ca.key', 'CAKEY'),
        ('filebeat/certs/client.key', 'CLIENTKEY'),
        ('.opensearch.primary.curlrc', 'user: "malcolm_internal:x"\n'),
        ('nginx/unrelated.txt', 'not identity'),
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        os.chmod(path, 0o600 if relative.endswith(('.key', 'key.pem', 'curlrc')) else 0o644)
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(config_dir))
    return tmp_path, config_dir, loaded


def _save(cfg, path, **kwargs):
    return SettingsFileHandler(cfg, InstallContext()).save_to_file(str(path), **kwargs)


def _load(path, **kwargs):
    cfg = MalcolmConfig()
    handler = SettingsFileHandler(cfg, InstallContext())
    missing = handler.load_from_file(str(path), **kwargs)
    return cfg, handler, missing


def _raw_text(data, name):
    return base64.b64decode(data['raw'][name]).decode()


def _assigns(text, variable):
    # the variable is set in the text (not just mentioned in a comment)
    return re.search(rf'^{variable}=', text or '', re.M) is not None


def test_auth_scope_export(malcolm_dir, tmp_path):
    _, _, cfg = malcolm_dir
    _save(cfg, tmp_path / 'auth.json', scope=SettingsScope.AUTH)
    data = json.loads((tmp_path / 'auth.json').read_text())
    assert data['metadata']['scope'] == 'auth'
    assert set(data['configuration']) and all(item_in_scope(k, SettingsScope.AUTH) for k in data['configuration'])
    assert 'installation' not in data
    assert 'NGINX_AUTH_MODE=keycloak' in _raw_text(data, 'auth-common.env')
    assert not _assigns(_raw_text(data, 'nginx.env'), 'NGINX_SSL')
    assert not any(_assigns(_raw_text(data, k), 'PCAP_NODE_NAME') for k in data['raw'])
    assert _mode(tmp_path / 'auth.json') == 0o600


def test_config_scope_export(malcolm_dir, tmp_path):
    _, _, cfg = malcolm_dir
    _save(cfg, tmp_path / 'config.json', scope=SettingsScope.CONFIG)
    data = json.loads((tmp_path / 'config.json').read_text())
    assert not [k for k in data['configuration'] if item_in_scope(k, SettingsScope.AUTH)]
    assert 'keycloak.env' not in data['raw'] or 'client-secret' not in _raw_text(data, 'keycloak.env')
    assert 'auth.env' not in data['raw']
    assert _assigns(_raw_text(data, 'nginx.env'), 'NGINX_SSL')


def test_unencrypted_export_warns_and_never_has_identity(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    with mock.patch.object(settings_file_handler.InstallerLogger, 'warning') as warning:
        result = _save(cfg, tmp_path / 'plain.json', malcolm_path=str(root))
    assert result == {'encrypted': False, 'identity_files': 0}
    assert 'identity' not in json.loads((tmp_path / 'plain.json').read_text())
    assert any('plain text' in str(c.args[0]) for c in warning.call_args_list)


def test_password_without_cryptography_writes_unencrypted(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    with mock.patch.object(settings_file_handler, 'cryptography_available', return_value=False):
        result = _save(cfg, tmp_path / 'fallback.json', password=PASSWORD, malcolm_path=str(root))
    assert result['encrypted'] is False
    data = json.loads((tmp_path / 'fallback.json').read_text())
    assert not is_encrypted_settings(data) and 'identity' not in data


@needs_cryptography
def test_encrypted_export_with_identity(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    result = _save(cfg, tmp_path / 'enc.json', password=PASSWORD, malcolm_path=str(root))
    assert result == {'encrypted': True, 'identity_files': 6}
    text = (tmp_path / 'enc.json').read_text()
    assert is_encrypted_settings(json.loads(text))
    assert 'client-secret' not in text and 'keycloak' not in text
    assert _mode(tmp_path / 'enc.json') == 0o600

    imported, handler, _ = _load(tmp_path / 'enc.json', password=PASSWORD)
    assert imported.get_value('authKeycloakClientSecret') == 'client-secret'
    assert set(handler.loaded_identity) == {
        'nginx/htpasswd',
        'nginx/certs/key.pem',
        'nginx/certs/cert.pem',
        'logstash/certs/ca.key',
        'filebeat/certs/client.key',
        '.opensearch.primary.curlrc',
    }
    assert handler.loaded_raw


@needs_cryptography
def test_encrypted_export_without_identity(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    result = _save(cfg, tmp_path / 'enc.json', password=PASSWORD, malcolm_path=str(root), include_identity=False)
    assert result == {'encrypted': True, 'identity_files': 0}
    _, handler, _ = _load(tmp_path / 'enc.json', password=PASSWORD)
    assert handler.loaded_identity is None


@needs_cryptography
def test_config_scope_never_has_identity(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    result = _save(cfg, tmp_path / 'enc.json', password=PASSWORD, malcolm_path=str(root), scope=SettingsScope.CONFIG)
    assert result['identity_files'] == 0


@needs_cryptography
def test_encrypted_import_needs_the_password(malcolm_dir, tmp_path):
    _, _, cfg = malcolm_dir
    _save(cfg, tmp_path / 'enc.json', password=PASSWORD)
    with pytest.raises(ValueError):
        _load(tmp_path / 'enc.json')
    with pytest.raises(SettingsDecryptionError):
        _load(tmp_path / 'enc.json', password='wrong')


def test_identity_in_an_unencrypted_file_is_ignored(malcolm_dir, tmp_path):
    root, _, cfg = malcolm_dir
    _save(cfg, tmp_path / 'plain.json')
    data = json.loads((tmp_path / 'plain.json').read_text())
    data['identity'] = collect_identity(str(root))
    (tmp_path / 'plain.json').write_text(json.dumps(data))
    with mock.patch.object(settings_file_handler.InstallerLogger, 'warning') as warning:
        _, handler, _ = _load(tmp_path / 'plain.json')
    assert handler.loaded_identity is None
    assert any('encrypted' in str(c.args[0]) for c in warning.call_args_list)


def test_scoped_import(malcolm_dir, tmp_path):
    _, _, cfg = malcolm_dir
    _save(cfg, tmp_path / 'all.json')
    auth_only, handler, missing = _load(tmp_path / 'all.json', scope=SettingsScope.AUTH)
    assert auth_only.get_value('authMode') == 'keycloak'
    assert auth_only.get_value('pcapNodeName') != 'sensor-7'
    assert all(item_in_scope(k, SettingsScope.AUTH) for k in missing['missing_configuration'])
    nginx_env = base64.b64decode(handler.loaded_raw['nginx.env']).decode() if 'nginx.env' in handler.loaded_raw else ''
    assert not _assigns(nginx_env, 'NGINX_SSL')

    config_only, _, _ = _load(tmp_path / 'all.json', scope=SettingsScope.CONFIG)
    assert config_only.get_value('pcapNodeName') == 'sensor-7'
    assert config_only.get_value('authMode') != 'keycloak'


# ---------------------------------------------------------------------------------------------
# identity files


def test_identity_round_trip(malcolm_dir, tmp_path):
    root, _, _ = malcolm_dir
    identity = collect_identity(str(root))
    assert 'nginx/unrelated.txt' not in identity
    target = tmp_path / 'rebuilt'
    written = restore_identity(identity, str(target))
    assert len(written) == len(identity)
    for relative in identity:
        assert (target / relative).read_bytes() == (root / relative).read_bytes()
        assert _mode(target / relative) == _mode(root / relative)


def test_identity_dry_run(malcolm_dir, tmp_path):
    root, _, _ = malcolm_dir
    written = restore_identity(collect_identity(str(root)), str(tmp_path / 'rebuilt'), dry_run=True)
    assert written and not (tmp_path / 'rebuilt').exists()


@pytest.mark.parametrize(
    'relative', ['../escape', '/etc/passwd', 'nginx/../../x', 'config/auth.env', 'nginx/nginx.conf']
)
def test_identity_refuses_other_paths(tmp_path, relative):
    identity = {relative: {'mode': 0o600, 'data': base64.b64encode(b'x').decode()}}
    with pytest.raises(ValueError):
        restore_identity(identity, str(tmp_path / 'target'))
    assert not (tmp_path / 'target').exists()


def _existing_identity(target):
    """An installation whose identity files a restore would replace."""
    for relative, contents in (('filebeat/certs/ca.crt', b'old ca'), ('filebeat/certs/client.crt', b'old client')):
        (target / relative).parent.mkdir(parents=True, exist_ok=True)
        (target / relative).write_bytes(contents)


def _entry(data: bytes):
    return {'mode': 0o600, 'data': base64.b64encode(data).decode()}


def test_identity_with_a_bad_entry_changes_nothing(tmp_path):
    # a valid entry sorted ahead of one that can't be decoded
    _existing_identity(tmp_path)
    identity = {
        'filebeat/certs/ca.crt': _entry(b'new ca'),
        'filebeat/certs/client.crt': {'mode': 0o600, 'data': 'not base64!'},
    }
    with pytest.raises(ValueError):
        restore_identity(identity, str(tmp_path))
    assert (tmp_path / 'filebeat/certs/ca.crt').read_bytes() == b'old ca'
    assert (tmp_path / 'filebeat/certs/client.crt').read_bytes() == b'old client'


def test_identity_write_failure_changes_nothing(tmp_path):
    # e.g., the disk fills up while writing the second file
    _existing_identity(tmp_path)
    identity = {'filebeat/certs/ca.crt': _entry(b'new ca'), 'filebeat/certs/client.crt': _entry(b'new client')}
    real_fdopen = os.fdopen
    calls = []

    def failing_fdopen(fd, *args, **kwargs):
        calls.append(fd)
        if len(calls) == 2:
            os.close(fd)
            raise OSError(28, 'No space left on device')
        return real_fdopen(fd, *args, **kwargs)

    with mock.patch('scripts.installer.utils.identity_files.os.fdopen', failing_fdopen):
        with pytest.raises(OSError):
            restore_identity(identity, str(tmp_path))
    assert (tmp_path / 'filebeat/certs/ca.crt').read_bytes() == b'old ca'
    assert (tmp_path / 'filebeat/certs/client.crt').read_bytes() == b'old client'
    # and nothing half-written is left behind
    assert sorted(os.listdir(tmp_path / 'filebeat/certs')) == ['ca.crt', 'client.crt']


def test_identity_replaces_the_set(tmp_path):
    _existing_identity(tmp_path)
    identity = {'filebeat/certs/ca.crt': _entry(b'new ca'), 'filebeat/certs/client.crt': _entry(b'new client')}
    restore_identity(identity, str(tmp_path))
    assert (tmp_path / 'filebeat/certs/ca.crt').read_bytes() == b'new ca'
    assert (tmp_path / 'filebeat/certs/client.crt').read_bytes() == b'new client'
    assert sorted(os.listdir(tmp_path / 'filebeat/certs')) == ['ca.crt', 'client.crt']


# ---------------------------------------------------------------------------------------------
# a remote OpenSearch account travels with its certificate check


def test_auth_scope_carries_the_opensearch_certificate_check(tmp_path):
    from scripts.installer.actions.auth_provisioning import provision_auth_files
    from scripts.installer.configs.constants.configuration_item_keys import (
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
    )
    from scripts.malcolm_auth import read_curlrc

    def remote(cfg):
        cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE, 'opensearch-remote')
        cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://opensearch.example.org:9200')
        return cfg

    assert item_in_scope(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY, SettingsScope.AUTH)
    assert item_in_scope(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY, SettingsScope.AUTH)
    assert not item_in_scope(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY, SettingsScope.CONFIG)

    source = remote(MalcolmConfig())
    source.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME, 'sensor')
    source.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD, 'sensor-password')
    source.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY, True)
    settings_path = tmp_path / 'auth.json'
    _save(source, settings_path, scope=SettingsScope.AUTH)
    assert json.loads(settings_path.read_text())['configuration'][KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY] is True

    # a target that doesn't verify certificates takes the account's check from the file
    target = remote(MalcolmConfig())
    assert target.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY) is False
    SettingsFileHandler(target, InstallContext()).load_from_file(str(settings_path), scope=SettingsScope.AUTH)
    assert target.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY) is True

    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    target.generate_env_files(str(config_dir))
    provision_auth_files(target, str(config_dir), malcolm_path=str(tmp_path))
    username, password, verify = read_curlrc(str(tmp_path / '.opensearch.primary.curlrc'))
    assert (username, password, verify) == ('sensor', 'sensor-password', True)


def test_auth_only_shows_the_certificate_check_with_the_account():
    from scripts.installer.configs.constants.configuration_item_keys import (
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
    )
    from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION

    cfg = MalcolmConfig()
    cfg.enable_auth_only()
    for key in (KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY, KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY):
        assert cfg.get_item(key).ui_parent == KEY_MENU_ITEM_AUTHENTICATION
    # right after the password
    assert (
        cfg.get_item(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY).sort_priority
        == cfg.get_item(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD).sort_priority + 1
    )

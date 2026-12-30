#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A Hedgehog configured without log forwarding ("Forward Network Logs to Malcolm" off).

The setting drives FILEBEAT_MAIN_LOGS and OPENSEARCH_URL, takes the connection to Malcolm's
OpenSearch out of the configuration, and has the auth provisioning step write the placeholder
certificates and credentials Malcolm's startup checks still require on both profiles.
"""

import os

import pytest

from scripts.installer.actions.auth_provisioning import ProvisionStatus, provision_auth_files
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_REMOTE_MALCOLM_HOST,
)
from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import validate_required
from scripts.installer.utils.env_file_utils import write_configuration_files
from scripts.installer.utils.settings_scope import SettingsScope, auth_item_keys, env_var_is_auth, item_in_scope
from scripts.malcolm_auth import write_curlrc
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM
from scripts.malcolm_utils import ParseCurlFile

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None

pytestmark = pytest.mark.skipif(dotenv_values is None, reason='python-dotenv not available')

STANDALONE_STEP = 'startup placeholders for a sensor that forwards nothing'
PRIMARY_ACCOUNT_STEP = 'primary OpenSearch/Elasticsearch account (.opensearch.primary.curlrc)'
CERT_NAMES = ('ca.crt', 'client.crt', 'client.key')
# the connection to the Malcolm this sensor forwards to
MALCOLM_CONNECTION = (
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
)


def _sensor(forward_logs=True):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, forward_logs)
    return cfg


@pytest.fixture
def malcolm_dir(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    return tmp_path, config_dir


def _save(cfg, malcolm_dir):
    """Save the configuration and provision what it needs; statuses by step name."""
    tmp_path, config_dir = malcolm_dir
    cfg.generate_env_files(str(config_dir))
    results = provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    return {r.name: r.status for r in results}


# ---------------------------------------------------------------------------------------------
# the setting


def test_only_a_sensor_can_stop_forwarding():
    cfg = MalcolmConfig()
    assert not cfg.is_item_visible(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS)
    assert cfg.get_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS) is True
    assert _sensor().is_item_visible(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS)

    # back to Malcolm, which runs Filebeat for its own pipeline
    cfg = _sensor(forward_logs=False)
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_MALCOLM)
    assert cfg.get_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS) is True


def test_it_sits_on_the_authentication_tab():
    assert MalcolmConfig().get_item(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS).ui_parent == KEY_MENU_ITEM_AUTHENTICATION


def test_it_travels_with_authentication():
    # install.py --auth and --settings-scope auth carry it
    assert KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS in auth_item_keys()
    assert item_in_scope(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, SettingsScope.AUTH)
    assert not item_in_scope(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, SettingsScope.CONFIG)


def test_turning_it_off_removes_the_connection_to_malcolm():
    cfg = _sensor()
    assert all(cfg.is_item_visible(key) for key in MALCOLM_CONNECTION)
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, False)
    assert not any(cfg.is_item_visible(key) for key in MALCOLM_CONNECTION)
    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL) == ''

    # and turning it back on brings the connection back
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, True)
    assert all(cfg.is_item_visible(key) for key in MALCOLM_CONNECTION)


def test_the_malcolm_host_does_not_bring_the_url_back():
    # a standalone sensor can still name a Malcolm (the reachback ACL on the ISO uses it)
    cfg = _sensor(forward_logs=False)
    cfg.set_value(KEY_CONFIG_ITEM_REMOTE_MALCOLM_HOST, '192.0.2.10')
    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL) == ''

    # forwarding again fills the URL in from that host
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, True)
    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL) == 'https://192.0.2.10:9200'


def test_the_connection_is_greyed_out_not_dropped_from_the_tab():
    # the GUI leaves out a setting that belongs to the other profile (_should_omit_item_for_profile:
    #   its condition is false here and true for the other profile) and only reconsiders that when
    #   the profile changes. These settings have to stay in the tab so the toggle can bring them back.
    from scripts.installer.core.dependencies import DEPENDENCY_CONFIG

    cfg = _sensor(forward_logs=False)
    for key in MALCOLM_CONNECTION:
        rule = DEPENDENCY_CONFIG[key].visibility
        dep_keys = rule.depends_on if isinstance(rule.depends_on, list) else [rule.depends_on]
        assert KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS in dep_keys, key

        def values(profile):
            return [profile if k == KEY_CONFIG_ITEM_MALCOLM_PROFILE else cfg.get_value(k) for k in dep_keys]

        assert not rule.condition(*values(PROFILE_HEDGEHOG)), key
        assert not rule.condition(*values(PROFILE_MALCOLM)), key


def test_a_blank_opensearch_url_is_not_an_issue_without_forwarding():
    cfg = _sensor()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, '')
    assert KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL in {i.key for i in validate_required(cfg)}

    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, False)
    assert KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL not in {i.key for i in validate_required(cfg)}


# ---------------------------------------------------------------------------------------------
# .env files


def test_env_round_trip(malcolm_dir):
    _, config_dir = malcolm_dir
    cfg = _sensor(forward_logs=False)
    cfg.generate_env_files(str(config_dir))
    assert dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == 'false'
    assert dotenv_values(config_dir / 'opensearch.env')['OPENSEARCH_URL'] == ''

    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(config_dir))
    assert loaded.get_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS) is False
    assert not loaded.get_load_issues()

    # and a sensor that does forward comes back the same way
    forwarding = _sensor()
    forwarding.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://malcolm.example.org:9200')
    forwarding.generate_env_files(str(config_dir))
    assert dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == 'true'
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(config_dir))
    assert loaded.get_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS) is True


# ---------------------------------------------------------------------------------------------
# provisioning


def test_the_placeholders_are_created(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    statuses = _save(_sensor(forward_logs=False), malcolm_dir)
    assert statuses[STANDALONE_STEP] == ProvisionStatus.CREATED
    # nothing writes real credentials for a Malcolm this sensor never talks to
    assert PRIMARY_ACCOUNT_STEP not in statuses

    curlrc = tmp_path / '.opensearch.primary.curlrc'
    assert ParseCurlFile(str(curlrc))['user'] == 'standalone'
    assert ParseCurlFile(str(curlrc))['password']
    assert (curlrc.stat().st_mode & 0o777) == 0o600
    assert sorted(os.listdir(tmp_path / 'filebeat' / 'certs')) == sorted(CERT_NAMES)


def test_a_sensor_that_forwards_gets_no_placeholders(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = _sensor()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://malcolm.example.org:9200')
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME, 'sensor')
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD, 'sensor-password')
    statuses = _save(cfg, malcolm_dir)
    assert STANDALONE_STEP not in statuses
    assert statuses[PRIMARY_ACCOUNT_STEP] == ProvisionStatus.CREATED
    assert ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))['user'] == 'sensor'
    # a sensor gets its forwarder certificates from Malcolm, not from here
    assert not (tmp_path / 'filebeat' / 'certs').exists()


def test_existing_certificates_and_credentials_are_kept(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    certs_dir = tmp_path / 'filebeat' / 'certs'
    certs_dir.mkdir(parents=True)
    for name in CERT_NAMES:
        (certs_dir / name).write_bytes(b'existing ' + name.encode())
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'sensor', 'sensor-password')

    assert _save(_sensor(forward_logs=False), malcolm_dir)[STANDALONE_STEP] == ProvisionStatus.PRESENT
    for name in CERT_NAMES:
        assert (certs_dir / name).read_bytes() == b'existing ' + name.encode()
    assert ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))['user'] == 'sensor'


def test_switching_with_auth_only_clears_the_url(malcolm_dir):
    # install.py --auth writes FILEBEAT_MAIN_LOGS (authentication scope) but not OPENSEARCH_URL (a
    #   config setting), so on a sensor that already has its certificates and account, provisioning
    #   is what clears the URL
    tmp_path, config_dir = malcolm_dir
    forwarding = _sensor()
    forwarding.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://192.0.2.10:9200')
    forwarding.generate_env_files(str(config_dir))
    certs_dir = tmp_path / 'filebeat' / 'certs'
    certs_dir.mkdir(parents=True)
    for name in CERT_NAMES:
        (certs_dir / name).write_bytes(b'from Malcolm')
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'sensor', 'sensor-password')

    cfg = MalcolmConfig()
    cfg.load_from_env_files(str(config_dir))
    cfg.enable_auth_only()
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, False)
    mapper = cfg.get_env_mapper()
    write_configuration_files(
        cfg, str(config_dir), env_var_filter=lambda file_name, variable: env_var_is_auth(file_name, variable, mapper)
    )
    assert dotenv_values(config_dir / 'opensearch.env')['OPENSEARCH_URL'] == 'https://192.0.2.10:9200'

    results = provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    assert {r.name: r.status for r in results}[STANDALONE_STEP] == ProvisionStatus.CREATED
    assert dotenv_values(config_dir / 'filebeat.env')['FILEBEAT_MAIN_LOGS'] == 'false'
    assert dotenv_values(config_dir / 'opensearch.env')['OPENSEARCH_URL'] == ''
    # the certificates and account are left as they were
    assert all((certs_dir / name).read_bytes() == b'from Malcolm' for name in CERT_NAMES)
    assert ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))['user'] == 'sensor'


def test_a_second_run_changes_nothing(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = _sensor(forward_logs=False)
    _save(cfg, malcolm_dir)
    before = (tmp_path / '.opensearch.primary.curlrc').read_text()

    assert _save(cfg, malcolm_dir)[STANDALONE_STEP] == ProvisionStatus.PRESENT
    assert (tmp_path / '.opensearch.primary.curlrc').read_text() == before


def test_missing_placeholders_are_replaced(malcolm_dir):
    # certificates deleted by hand, or a configuration from before this setting existed
    tmp_path, _ = malcolm_dir
    cfg = _sensor(forward_logs=False)
    _save(cfg, malcolm_dir)
    certs_dir = tmp_path / 'filebeat' / 'certs'
    (certs_dir / 'client.crt').write_bytes(b'real certificate from Malcolm')
    (certs_dir / 'ca.crt').unlink()

    assert _save(cfg, malcolm_dir)[STANDALONE_STEP] == ProvisionStatus.CREATED
    assert sorted(os.listdir(certs_dir)) == sorted(CERT_NAMES)
    # only what was missing is created; the rest is left alone
    assert (certs_dir / 'client.crt').read_bytes() == b'real certificate from Malcolm'


def test_dry_run_writes_nothing(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    cfg = _sensor(forward_logs=False)
    cfg.generate_env_files(str(config_dir))
    results = provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path), dry_run=True)
    assert {r.name: r.status for r in results}[STANDALONE_STEP] == ProvisionStatus.WOULD_CREATE
    assert not (tmp_path / '.opensearch.primary.curlrc').exists()
    assert not (tmp_path / 'filebeat' / 'certs').exists()


# ---------------------------------------------------------------------------------------------
# a sensor's stored account survives forwarding being turned off and on again


def _loaded(config_dir, malcolm_path):
    cfg = MalcolmConfig()
    with cfg.bulk_load():
        cfg.load_from_env_files(str(config_dir))
        cfg.load_from_auth_files(str(malcolm_path))
    return cfg


def _standalone_sensor_with_an_account(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    cfg = _sensor(forward_logs=False)
    cfg.generate_env_files(str(config_dir))
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'sensor_svc', 'RealWorkingPassword')
    return tmp_path, config_dir


def test_the_account_is_kept_when_forwarding_comes_back(malcolm_dir):
    tmp_path, config_dir = _standalone_sensor_with_an_account(malcolm_dir)
    cfg = _loaded(config_dir, tmp_path)
    # loaded even though its setting isn't showing while forwarding is off
    assert cfg.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME) == 'sensor_svc'

    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, True)
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://malcolm.example.org:9200')
    provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    parsed = ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))
    assert (parsed['user'], parsed['password']) == ('sensor_svc', 'RealWorkingPassword')


def test_an_account_nothing_supplied_is_kept(malcolm_dir):
    # e.g., a configuration that didn't load the stored account: blank isn't a request to clear it
    tmp_path, config_dir = _standalone_sensor_with_an_account(malcolm_dir)
    cfg = _sensor()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://malcolm.example.org:9200')
    provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    assert ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))['user'] == 'sensor_svc'


def test_emptying_the_username_clears_the_account(malcolm_dir):
    tmp_path, config_dir = _standalone_sensor_with_an_account(malcolm_dir)
    cfg = _loaded(config_dir, tmp_path)
    cfg.set_value(KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS, True)
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL, 'https://malcolm.example.org:9200')
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME, '')
    provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path))
    assert (tmp_path / '.opensearch.primary.curlrc').read_text() == ''


def test_the_local_internal_account_is_not_a_setting(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    MalcolmConfig().generate_env_files(str(config_dir))  # Malcolm with its own OpenSearch
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'malcolm_internal', 'generated')
    assert _loaded(config_dir, tmp_path).get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME) == ''

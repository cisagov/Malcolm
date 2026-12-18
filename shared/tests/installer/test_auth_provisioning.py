#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The provisioning step that creates certificates, internal passwords, the local OpenSearch account
and the LDAP stub after the configuration is saved."""

import os
from unittest import mock

import pytest

from scripts import malcolm_auth
from scripts.installer.actions import auth_provisioning
from scripts.installer.actions.auth_provisioning import ProvisionStatus, provision_auth_files
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
)
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_constants import PROFILE_HEDGEHOG
from scripts.malcolm_utils import ParseCurlFile

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None

pytestmark = pytest.mark.skipif(dotenv_values is None, reason='python-dotenv not available')

MALCOLM_DEFAULT_STEPS = {
    'self-signed HTTPS certificate',
    'log forwarder certificates',
    'local OpenSearch internal account',
    'PostgreSQL superuser password',
    'NetBox internal passwords',  # NetBox defaults to local on the Malcolm profile
    'Valkey password',
}


def _fake_keygen(outdir=None, ca_prefix=None, server_prefix=None, client_prefix=None, dhparam_prefix=None, **kw):
    names = []
    if dhparam_prefix:
        names.append(f'{dhparam_prefix}.pem')
    for prefix in (ca_prefix, server_prefix, client_prefix):
        if prefix:
            names.extend((f'{prefix}.key', f'{prefix}.crt'))
    written = []
    for name in names:
        path = os.path.join(outdir, name)
        with open(path, 'w') as f:
            f.write(name)
        written.append(path)
    return written


@pytest.fixture
def malcolm_dir(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    MalcolmConfig().generate_env_files(str(config_dir))
    for d in ('nginx', 'htadmin'):
        (tmp_path / d).mkdir()
    with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', side_effect=_fake_keygen):
        yield tmp_path, config_dir


ADMIN = 'administrator account'
PRIMARY_ACCOUNT = 'primary OpenSearch/Elasticsearch account (.opensearch.primary.curlrc)'
SECONDARY_ACCOUNT = 'secondary OpenSearch/Elasticsearch account (.opensearch.secondary.curlrc)'


def _run(cfg, malcolm_dir, include_accounts=False, **kwargs):
    """Statuses by step name. Without include_accounts, the steps that save what the user entered
    (accounts) are left out, so these tests are about what's generated."""
    tmp_path, config_dir = malcolm_dir
    results = provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path), **kwargs)
    statuses = {r.name: r.status for r in results}
    if not include_accounts:
        for name in (ADMIN, PRIMARY_ACCOUNT, SECONDARY_ACCOUNT):
            statuses.pop(name, None)
    return statuses


def _env(config_dir, name):
    return dotenv_values(config_dir / name)


def test_fresh_malcolm(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    statuses = _run(MalcolmConfig(), malcolm_dir)
    assert statuses == {name: ProvisionStatus.CREATED for name in MALCOLM_DEFAULT_STEPS}

    assert sorted(os.listdir(tmp_path / 'nginx' / 'certs')) == ['cert.pem', 'dhparam.pem', 'key.pem']
    assert sorted(os.listdir(tmp_path / 'logstash' / 'certs')) == ['ca.crt', 'ca.key', 'server.crt', 'server.key']
    assert sorted(os.listdir(tmp_path / 'filebeat' / 'certs')) == ['ca.crt', 'client.crt', 'client.key']
    assert ParseCurlFile(str(tmp_path / '.opensearch.primary.curlrc'))['user'] == 'malcolm_internal'
    assert len(_env(config_dir, 'postgres.env')['POSTGRES_PASSWORD']) == 24
    assert len(_env(config_dir, 'valkey.env')['VALKEY_PASSWORD']) == 24
    assert len(_env(config_dir, 'postgres.env')['POSTGRES_NETBOX_PASSWORD']) == 24
    # not used by the default configuration
    assert set(_env(config_dir, 'postgres.env')['POSTGRES_KEYCLOAK_PASSWORD']) == {'x'}
    assert not (tmp_path / 'nginx' / 'nginx_ldap.conf').exists()


def test_second_run_changes_nothing(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    _run(MalcolmConfig(), malcolm_dir)
    before_env = {name: _env(config_dir, name) for name in ('postgres.env', 'valkey.env', 'netbox-secret.env')}
    before_key = (tmp_path / 'nginx' / 'certs' / 'key.pem').stat().st_mtime_ns
    before_curlrc = (tmp_path / '.opensearch.primary.curlrc').read_text()

    statuses = _run(MalcolmConfig(), malcolm_dir)
    assert statuses == {name: ProvisionStatus.PRESENT for name in MALCOLM_DEFAULT_STEPS}
    assert {name: _env(config_dir, name) for name in ('postgres.env', 'valkey.env', 'netbox-secret.env')} == before_env
    assert (tmp_path / 'nginx' / 'certs' / 'key.pem').stat().st_mtime_ns == before_key
    assert (tmp_path / '.opensearch.primary.curlrc').read_text() == before_curlrc


def test_netbox_keycloak_and_ldap_when_configured(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, 'local')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'keycloak')
    statuses = _run(cfg, malcolm_dir)
    assert statuses['NetBox internal passwords'] == ProvisionStatus.CREATED
    assert statuses["embedded Keycloak's database password"] == ProvisionStatus.CREATED
    secrets = _env(config_dir, 'netbox-secret.env')
    assert len(secrets['SECRET_KEY']) == 50
    assert len(secrets['SUPERUSER_API_TOKEN']) == 40
    assert len(_env(config_dir, 'postgres.env')['POSTGRES_KEYCLOAK_PASSWORD']) == 24

    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'ldap')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS, True)
    statuses = _run(cfg, malcolm_dir)
    assert statuses['LDAP configuration stub (nginx/nginx_ldap.conf)'] == ProvisionStatus.CREATED
    assert 'ldap://ds.example.com:3268/' in (tmp_path / 'nginx' / 'nginx_ldap.conf').read_text()


def test_embedded_keycloak_only(malcolm_dir):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'keycloak_remote')
    assert "embedded Keycloak's database password" not in _run(cfg, malcolm_dir)


def test_remote_opensearch_has_no_local_account(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE, 'opensearch-remote')
    assert 'local OpenSearch internal account' not in _run(cfg, malcolm_dir)
    assert not (tmp_path / '.opensearch.primary.curlrc').exists()


def test_hedgehog(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    assert _run(cfg, malcolm_dir) == {'Valkey password': ProvisionStatus.CREATED}
    # a sensor gets its forwarder certificates from Malcolm
    assert not (tmp_path / 'filebeat' / 'certs').exists()


def test_existing_password_is_never_replaced(malcolm_dir):
    _, config_dir = malcolm_dir
    postgres_env = config_dir / 'postgres.env'
    postgres_env.write_text(
        postgres_env.read_text().replace('POSTGRES_PASSWORD=xxxxxxxxxxxxxxxx', 'POSTGRES_PASSWORD=inuse')
    )
    assert _run(MalcolmConfig(), malcolm_dir)['PostgreSQL superuser password'] == ProvisionStatus.PRESENT
    assert _env(config_dir, 'postgres.env')['POSTGRES_PASSWORD'] == 'inuse'


def test_partially_set_netbox_passwords_left_alone(malcolm_dir):
    # one real value means the database may already be using these; leave all of them alone
    _, config_dir = malcolm_dir
    secret_env = config_dir / 'netbox-secret.env'
    secret_env.write_text(secret_env.read_text().replace('SUPERUSER_PASSWORD=', 'SUPERUSER_PASSWORD=chosen'))
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, 'local')
    assert _run(cfg, malcolm_dir)['NetBox internal passwords'] == ProvisionStatus.PRESENT
    assert set(_env(config_dir, 'netbox-secret.env')['SECRET_KEY']) == {'x'}


def test_dry_run_writes_nothing(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    before = {p.name: p.read_text() for p in config_dir.glob('*.env')}
    statuses = _run(MalcolmConfig(), malcolm_dir, dry_run=True)
    assert statuses == {name: ProvisionStatus.WOULD_CREATE for name in MALCOLM_DEFAULT_STEPS}
    assert {p.name: p.read_text() for p in config_dir.glob('*.env')} == before
    assert not (tmp_path / 'nginx' / 'certs').exists()
    assert not (tmp_path / '.opensearch.primary.curlrc').exists()


def test_a_failure_does_not_stop_the_rest(malcolm_dir):
    _, config_dir = malcolm_dir
    with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', return_value=None):
        statuses = _run(MalcolmConfig(), malcolm_dir)
    assert statuses['self-signed HTTPS certificate'] == ProvisionStatus.FAILED
    assert statuses['log forwarder certificates'] == ProvisionStatus.FAILED
    assert statuses['PostgreSQL superuser password'] == ProvisionStatus.CREATED
    assert statuses['Valkey password'] == ProvisionStatus.CREATED


def test_ownership_outside_the_config_dir(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    with mock.patch.object(auth_provisioning.os, 'chown') as chown:
        _run(MalcolmConfig(), malcolm_dir, owner=(1000, 1000))
    chowned = {call.args[0] for call in chown.call_args_list}
    assert str(tmp_path / 'nginx' / 'certs') in chowned
    assert str(tmp_path / 'nginx' / 'certs' / 'key.pem') in chowned
    assert str(tmp_path / 'filebeat' / 'certs' / 'client.key') in chowned
    assert str(tmp_path / '.opensearch.primary.curlrc') in chowned
    # the config directory's ownership is the caller's job
    assert not [p for p in chowned if os.path.dirname(p) == str(config_dir)]
    assert all(call.args[1:3] == (1000, 1000) for call in chown.call_args_list)


def test_no_owner_no_chown(malcolm_dir):
    with mock.patch.object(auth_provisioning.os, 'chown') as chown:
        _run(MalcolmConfig(), malcolm_dir)
    chown.assert_not_called()

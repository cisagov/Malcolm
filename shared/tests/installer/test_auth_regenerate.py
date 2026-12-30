#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""One-shot requests to regenerate certificates and internal passwords, the LDAP server type, and
the confirmation before replacing passwords a database may already use."""

import json
import os
from unittest import mock

import pytest

from scripts import malcolm_auth
from scripts.installer.actions import auth_provisioning
from scripts.installer.actions.auth_provisioning import ProvisionStatus, provision_auth_files
from scripts.installer.configs.constants.configuration_item_keys import REGENERATE_ITEM_KEYS_BY_TARGET
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared import prompt_utils
from scripts.installer.utils.settings_file_handler import SettingsFileHandler

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None

pytestmark = pytest.mark.skipif(dotenv_values is None, reason='python-dotenv not available')

REGENERATE = 'authRegenerate'
WEBCERTS = 'authRegenerateWebCerts'
FWCERTS = 'authRegenerateFwCerts'
POSTGRES = 'authRegeneratePostgres'
KEYCLOAKDB = 'authRegenerateKeycloakDb'
VALKEY = 'authRegenerateValkey'
ALL_REQUESTS = set(REGENERATE_ITEM_KEYS_BY_TARGET.values())


class _Keygen:
    def __init__(self):
        self.calls = 0

    def __call__(self, outdir=None, ca_prefix=None, server_prefix=None, client_prefix=None, dhparam_prefix=None, **kw):
        self.calls += 1
        names = [f'{dhparam_prefix}.pem'] if dhparam_prefix else []
        for prefix in (ca_prefix, server_prefix, client_prefix):
            if prefix:
                names.extend((f'{prefix}.key', f'{prefix}.crt'))
        written = []
        for name in names:
            path = os.path.join(outdir, name)
            with open(path, 'w') as f:
                f.write(f'{name} #{self.calls}')
            written.append(path)
        return written


@pytest.fixture
def malcolm_dir(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    MalcolmConfig().generate_env_files(str(config_dir))
    for d in ('nginx', 'htadmin'):
        (tmp_path / d).mkdir()
    keygen = _Keygen()
    with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', side_effect=keygen):
        yield tmp_path, config_dir, keygen


def _provision(cfg, malcolm_dir, **kwargs):
    tmp_path, config_dir, _ = malcolm_dir
    return {
        r.name: r.status
        for r in provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path), **kwargs)
    }


def _request(cfg, *keys):
    cfg.set_value(REGENERATE, True)
    for key in keys:
        cfg.set_value(key, True)
    return cfg


# ---------------------------------------------------------------------------------------------
# settings


def test_requests_show_under_the_parent_where_they_apply():
    cfg = MalcolmConfig()
    assert cfg.is_item_visible(REGENERATE)
    assert not any(cfg.is_item_visible(k) for k in ALL_REQUESTS)
    cfg.set_value(REGENERATE, True)
    visible = {k for k in ALL_REQUESTS if cfg.is_item_visible(k)}
    assert visible == ALL_REQUESTS - {KEYCLOAKDB}  # basic authentication: no embedded Keycloak
    cfg.set_value('authMode', 'keycloak')
    assert cfg.is_item_visible(KEYCLOAKDB)
    cfg.set_value('malcolmProfile', 'hedgehog')
    assert {k for k in ALL_REQUESTS if cfg.is_item_visible(k)} == {VALKEY}


def test_turning_the_parent_off_clears_the_requests():
    cfg = _request(MalcolmConfig(), WEBCERTS, POSTGRES)
    cfg.set_value(REGENERATE, False)
    assert not cfg.get_value(WEBCERTS) and not cfg.get_value(POSTGRES)


def test_requests_and_ldap_server_type_never_exported(tmp_path):
    cfg = _request(MalcolmConfig(), WEBCERTS)
    cfg.set_value('authLdapServerType', 'openldap')
    assert not ({REGENERATE, WEBCERTS, 'authLdapServerType'} & set(cfg.to_dict_values_only()))
    SettingsFileHandler(cfg, InstallContext()).save_to_file(str(tmp_path / 'settings.json'))
    data = json.loads((tmp_path / 'settings.json').read_text())
    assert not [k for k in data['configuration'] if k.startswith('authRegenerate')]
    assert 'regenerate' not in data

    # so re-importing an exported file regenerates nothing, and nothing is reported missing
    imported = MalcolmConfig()
    missing = SettingsFileHandler(imported, InstallContext()).load_from_file(str(tmp_path / 'settings.json'))
    assert not imported.get_value(REGENERATE)
    assert not [k for k in missing['missing_configuration'] if k.startswith('authRegenerate')]


def test_settings_file_regenerate_list(tmp_path):
    cfg = MalcolmConfig()
    SettingsFileHandler(cfg, InstallContext()).save_to_file(str(tmp_path / 'settings.json'))
    data = json.loads((tmp_path / 'settings.json').read_text())
    data['regenerate'] = ['webcerts', 'POSTGRES', 'nonsense']
    (tmp_path / 'settings.json').write_text(json.dumps(data))

    imported = MalcolmConfig()
    with mock.patch('scripts.installer.utils.settings_file_handler.InstallerLogger.warning') as warning:
        SettingsFileHandler(imported, InstallContext()).load_from_file(str(tmp_path / 'settings.json'))
    assert imported.get_value(REGENERATE)
    assert imported.get_value(WEBCERTS) and imported.get_value(POSTGRES)
    assert not imported.get_value(FWCERTS)
    assert any('nonsense' in str(c.args[0]) for c in warning.call_args_list)


def test_settings_file_regenerate_must_be_a_list(tmp_path):
    cfg = MalcolmConfig()
    SettingsFileHandler(cfg, InstallContext()).save_to_file(str(tmp_path / 'settings.json'))
    data = json.loads((tmp_path / 'settings.json').read_text())
    data['regenerate'] = 'webcerts'
    (tmp_path / 'settings.json').write_text(json.dumps(data))
    imported = MalcolmConfig()
    SettingsFileHandler(imported, InstallContext()).load_from_file(str(tmp_path / 'settings.json'))
    assert not imported.get_value(REGENERATE)


# ---------------------------------------------------------------------------------------------
# provisioning


def test_nothing_regenerated_without_a_request(malcolm_dir):
    _, config_dir, keygen = malcolm_dir
    _provision(MalcolmConfig(), malcolm_dir)
    calls, password = keygen.calls, dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD']
    statuses = _provision(MalcolmConfig(), malcolm_dir)
    assert statuses['self-signed HTTPS certificate'] == ProvisionStatus.PRESENT
    assert keygen.calls == calls
    assert dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD'] == password


def test_requested_items_regenerated(malcolm_dir):
    tmp_path, config_dir, keygen = malcolm_dir
    _provision(MalcolmConfig(), malcolm_dir)
    old_key = (tmp_path / 'nginx' / 'certs' / 'key.pem').read_text()
    old_forwarder = (tmp_path / 'logstash' / 'certs' / 'server.key').read_text()
    old_password = dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD']
    old_valkey = dotenv_values(config_dir / 'valkey.env')['VALKEY_PASSWORD']

    cfg = _request(MalcolmConfig(), WEBCERTS, POSTGRES)
    with mock.patch.object(auth_provisioning.InstallerLogger, 'warning') as warning:
        statuses = _provision(cfg, malcolm_dir)
    assert statuses['self-signed HTTPS certificate'] == ProvisionStatus.CREATED
    assert statuses['PostgreSQL superuser password'] == ProvisionStatus.CREATED
    assert statuses['log forwarder certificates'] == ProvisionStatus.PRESENT
    assert (tmp_path / 'nginx' / 'certs' / 'key.pem').read_text() != old_key
    assert (tmp_path / 'logstash' / 'certs' / 'server.key').read_text() == old_forwarder
    assert dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD'] != old_password
    assert dotenv_values(config_dir / 'valkey.env')['VALKEY_PASSWORD'] == old_valkey
    # replacing passwords a database may use is logged as a warning
    assert any('PostgreSQL superuser password' in str(c.args[0]) for c in warning.call_args_list)


def test_requests_ignored_where_they_dont_apply(malcolm_dir):
    _, config_dir, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value(REGENERATE, True)
    cfg.set_value(KEYCLOAKDB, True)  # but the authentication method isn't embedded Keycloak
    statuses = _provision(cfg, malcolm_dir)
    assert "embedded Keycloak's database password" not in statuses
    assert set(dotenv_values(config_dir / 'postgres.env')['POSTGRES_KEYCLOAK_PASSWORD']) == {'x'}


def test_dry_run_regenerates_nothing(malcolm_dir):
    _, config_dir, _ = malcolm_dir
    _provision(MalcolmConfig(), malcolm_dir)
    password = dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD']
    statuses = _provision(_request(MalcolmConfig(), POSTGRES), malcolm_dir, dry_run=True)
    assert statuses['PostgreSQL superuser password'] == ProvisionStatus.WOULD_CREATE
    assert dotenv_values(config_dir / 'postgres.env')['POSTGRES_PASSWORD'] == password


@pytest.mark.parametrize('server_type, expected', [('winldap', 'sAMAccountName'), ('openldap', 'posixAccount')])
def test_ldap_server_type_picks_the_template(malcolm_dir, server_type, expected):
    tmp_path, _, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value('authMode', 'ldap')
    cfg.set_value('authLdapServerType', server_type)
    _provision(cfg, malcolm_dir)
    assert expected in (tmp_path / 'nginx' / 'nginx_ldap.conf').read_text()


def test_ldap_server_type_only_for_ldap():
    cfg = MalcolmConfig()
    assert not cfg.is_item_visible('authLdapServerType')
    cfg.set_value('authMode', 'ldap')
    assert cfg.is_item_visible('authLdapServerType')


# ---------------------------------------------------------------------------------------------
# confirmation before replacing what's in use


def _config_loaded_from(malcolm_dir):
    _, config_dir, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.load_from_env_files(str(config_dir))
    return cfg


def test_confirmation_message_only_when_passwords_are_set(malcolm_dir):
    _, config_dir, _ = malcolm_dir
    confirm = MalcolmConfig().get_item(POSTGRES).metadata['confirm_enable']
    with mock.patch.object(auth_provisioning, 'get_malcolm_dir', return_value=str(malcolm_dir[0])):
        assert confirm(_config_loaded_from(malcolm_dir)) is None  # template placeholders
        _provision(MalcolmConfig(), malcolm_dir)
        message = confirm(_config_loaded_from(malcolm_dir))
    assert message and 'database' in message


def test_forwarder_confirmation_mentions_hedgehogs(malcolm_dir):
    tmp_path, _, _ = malcolm_dir
    confirm = MalcolmConfig().get_item(FWCERTS).metadata['confirm_enable']
    from scripts.installer.configs.configuration_items import auth as auth_items

    with mock.patch.object(auth_items, 'get_malcolm_dir', return_value=str(tmp_path)):
        assert confirm(_config_loaded_from(malcolm_dir)) is None
        _provision(MalcolmConfig(), malcolm_dir)
        assert 'Hedgehog' in confirm(_config_loaded_from(malcolm_dir))


def _prompt_bool(cfg, key, answers):
    replies = iter(answers)
    asked = []

    def yes_or_no(question, **kwargs):
        asked.append(question)
        return next(replies)

    with mock.patch.object(prompt_utils, 'InstallerYesOrNo', side_effect=yes_or_no):
        result = prompt_utils.prompt_config_item_value(ui_mode=0, config_item=cfg.get_item(key), malcolm_config=cfg)
    return result, asked


def test_prompt_asks_again_before_replacing(malcolm_dir):
    from scripts.installer.configs.configuration_items import auth as auth_items

    with mock.patch.object(auth_items, 'get_malcolm_dir', return_value=str(malcolm_dir[0])):
        _provision(MalcolmConfig(), malcolm_dir)
        cfg = _config_loaded_from(malcolm_dir)
        cfg.set_value(REGENERATE, True)
        assert _prompt_bool(cfg, POSTGRES, [True, False]) == (None, mock.ANY)  # declined
        result, asked = _prompt_bool(cfg, POSTGRES, [True, True])
        assert result is True and len(asked) == 2


def test_prompt_doesnt_ask_again_when_nothing_is_at_risk(malcolm_dir):
    from scripts.installer.configs.configuration_items import auth as auth_items

    with mock.patch.object(auth_items, 'get_malcolm_dir', return_value=str(malcolm_dir[0])):
        cfg = _config_loaded_from(malcolm_dir)  # template placeholders only
        cfg.set_value(REGENERATE, True)
        result, asked = _prompt_bool(cfg, POSTGRES, [True])
    assert result is True and len(asked) == 1


def test_requests_display_as_yes_or_no():
    # "Regenerate Certificates or Passwords" and "New ... Password" are checkboxes, not secrets
    from scripts.installer.ui.shared.menu_builder import ValueFormatter
    from scripts.installer.utils.summary_utils import build_configuration_summary_items, format_summary_value

    cfg = _request(MalcolmConfig(), POSTGRES)
    for key in (REGENERATE, POSTGRES):
        assert ValueFormatter.format_item_value(cfg, key, cfg.get_item(key)) == 'Yes'
        assert ValueFormatter.format_config_value(cfg.get_item(key).label, True) == 'Yes'
    items = build_configuration_summary_items(cfg, '/tmp')
    summary = {label: format_summary_value(label, value) for label, value in items}
    assert summary['Regenerate Certificates or Passwords'] == 'New PostgreSQL Superuser Password'
    # text under a label like that is still masked when nothing else says whether it's secret
    assert ValueFormatter.format_config_value('Some Password', 'abc') == '********'


def _regenerate_summary(cfg):
    from scripts.installer.utils.summary_utils import build_configuration_summary_items

    lines = [(label, value) for label, value in build_configuration_summary_items(cfg, '/tmp')]
    regenerate = [value for label, value in lines if label == 'Regenerate Certificates or Passwords']
    others = [label for label, _ in lines if label.startswith('New ')]
    return regenerate, others


def test_summary_says_what_will_be_regenerated():
    # one line naming what will be replaced; the requests' own lines are left out
    regenerate, others = _regenerate_summary(_request(MalcolmConfig(), WEBCERTS, POSTGRES))
    assert regenerate == ['New HTTPS Certificate, New PostgreSQL Superuser Password']
    assert others == []


def test_summary_with_nothing_selected():
    regenerate, _ = _regenerate_summary(_request(MalcolmConfig()))
    assert regenerate == ['nothing selected']


def test_summary_leaves_out_requests_that_dont_apply():
    cfg = _request(MalcolmConfig(), KEYCLOAKDB)  # basic authentication: no embedded Keycloak
    assert _regenerate_summary(cfg)[0] == ['nothing selected']


def test_summary_without_the_parent_on():
    assert _regenerate_summary(MalcolmConfig()) == ([], [])

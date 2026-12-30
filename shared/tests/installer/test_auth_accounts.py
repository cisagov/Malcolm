#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The administrator account (write-only password, kept as a hash in auth.env and htpasswd) and the
remote OpenSearch/Elasticsearch accounts (kept in .opensearch.*.curlrc): loading, validation,
prompting, display, export, and saving them with the provisioning step."""

import base64
import os
from unittest import mock

import pytest

from scripts import malcolm_auth
from scripts.installer.actions.auth_provisioning import ProvisionStatus, provision_auth_files
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import admin_account_issues, validate_required
from scripts.installer.ui.shared import prompt_utils
from scripts.installer.ui.shared.menu_builder import ValueFormatter
from scripts.malcolm_auth import (
    AuthPaths,
    admin_password_hash,
    admin_username,
    htpasswd_hash,
    read_curlrc,
    rename_admin,
    set_admin_credentials,
    sha512_crypt,
    write_curlrc,
)

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None

pytestmark = pytest.mark.skipif(dotenv_values is None, reason='python-dotenv not available')

ADMIN_USERNAME = 'authAdminUsername'
ADMIN_PASSWORD = 'authAdminPassword'
PRIMARY_USERNAME = 'opensearchPrimaryUsername'
PRIMARY_PASSWORD = 'opensearchPrimaryPassword'
SECONDARY_USERNAME = 'opensearchSecondaryUsername'
SECONDARY_PASSWORD = 'opensearchSecondaryPassword'

ADMIN = 'administrator account'
PRIMARY = 'primary OpenSearch/Elasticsearch account (.opensearch.primary.curlrc)'
SECONDARY = 'secondary OpenSearch/Elasticsearch account (.opensearch.secondary.curlrc)'


def _fake_keygen(outdir=None, **kw):
    return []


@pytest.fixture
def malcolm_dir(tmp_path):
    config_dir = tmp_path / 'config'
    config_dir.mkdir()
    MalcolmConfig().generate_env_files(str(config_dir))
    for d in ('nginx', 'htadmin'):
        (tmp_path / d).mkdir()
    with mock.patch.object(malcolm_auth, 'openssl_self_signed_keygen', side_effect=_fake_keygen):
        yield tmp_path, config_dir


def _paths(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    return AuthPaths(str(tmp_path), str(config_dir))


def _load(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    cfg = MalcolmConfig()
    cfg.load_from_env_files(str(config_dir))
    cfg.load_from_auth_files(str(tmp_path))
    return cfg


def _provision(cfg, malcolm_dir, **kwargs):
    tmp_path, config_dir = malcolm_dir
    results = provision_auth_files(cfg, str(config_dir), malcolm_path=str(tmp_path), **kwargs)
    return {r.name: r for r in results}


# ---------------------------------------------------------------------------------------------
# malcolm_auth helpers


def test_template_placeholder_is_not_a_password(malcolm_dir):
    paths = _paths(malcolm_dir)
    assert admin_username(paths) == 'admin'  # auth.env.example
    assert admin_password_hash(paths) is None


def test_rename_admin_keeps_the_password(malcolm_dir):
    paths = _paths(malcolm_dir)
    set_admin_credentials(paths, 'analyst', password='correct-horse')
    stored = admin_password_hash(paths)
    malcolm_auth.replace_htpasswd_user(paths.htpasswd, 'sensor', '$2y$12$sensor')
    # a password changed in htadmin leaves a different hash in htpasswd than in auth.env
    malcolm_auth.replace_htpasswd_user(paths.htpasswd, 'analyst', '$2y$12$fromhtadmin')

    rename_admin(paths, 'administrator')
    assert admin_username(paths) == 'administrator'
    assert admin_password_hash(paths) == stored
    assert htpasswd_hash(paths.htpasswd, 'administrator') == '$2y$12$fromhtadmin'
    assert htpasswd_hash(paths.htpasswd, 'analyst') is None
    assert htpasswd_hash(paths.htpasswd, 'sensor') == '$2y$12$sensor'


def test_rename_admin_needs_a_stored_password(malcolm_dir):
    with pytest.raises(ValueError):
        rename_admin(_paths(malcolm_dir), 'administrator')


def test_read_curlrc(tmp_path):
    curlrc = str(tmp_path / '.opensearch.primary.curlrc')
    assert read_curlrc(curlrc) == ('', '', False)
    write_curlrc(curlrc, 'sensor', 'p:w"d', ssl_verify=True)
    assert read_curlrc(curlrc) == ('sensor', 'p:w"d', True)


# ---------------------------------------------------------------------------------------------
# loading


def test_stored_admin_password(malcolm_dir):
    assert not _load(malcolm_dir).is_secret_stored(ADMIN_PASSWORD)
    set_admin_credentials(_paths(malcolm_dir), 'analyst', password='correct-horse')
    cfg = _load(malcolm_dir)
    assert cfg.is_secret_stored(ADMIN_PASSWORD)
    assert cfg.is_write_only(ADMIN_PASSWORD)
    assert cfg.get_value(ADMIN_PASSWORD) == ''  # never loaded
    assert cfg.get_value(ADMIN_USERNAME) == 'analyst'


def test_admin_password_never_exported(malcolm_dir):
    cfg = MalcolmConfig()
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    exported = cfg.to_dict_values_only()
    assert ADMIN_PASSWORD not in exported
    assert 'correct-horse' not in repr(exported)


def test_admin_username_is_written_by_provisioning_not_env_files(malcolm_dir):
    _, config_dir = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value(ADMIN_USERNAME, 'analyst')
    cfg.generate_env_files(str(config_dir))
    assert dotenv_values(config_dir / 'auth.env')['MALCOLM_USERNAME'] == 'admin'


def test_opensearch_accounts_load_where_used(malcolm_dir):
    tmp_path, config_dir = malcolm_dir
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'malcolm_internal', 'generated')
    # a local primary OpenSearch: the file holds the generated internal account, not a setting
    assert _load(malcolm_dir).get_value(PRIMARY_USERNAME) == ''

    cfg = MalcolmConfig()
    cfg.set_value('opensearchPrimaryMode', 'opensearch-remote')
    cfg.set_value('opensearchPrimaryUrl', 'https://os.example.org:9200')
    cfg.generate_env_files(str(config_dir))
    write_curlrc(str(tmp_path / '.opensearch.primary.curlrc'), 'sensor', 's3cret')
    loaded = _load(malcolm_dir)
    assert (loaded.get_value(PRIMARY_USERNAME), loaded.get_value(PRIMARY_PASSWORD)) == ('sensor', 's3cret')


# ---------------------------------------------------------------------------------------------
# validation


def test_admin_account_required_when_used():
    cfg = MalcolmConfig()
    assert {i.key for i in admin_account_issues(cfg)} == {ADMIN_PASSWORD}
    cfg.set_value(ADMIN_USERNAME, '')
    assert {i.key for i in admin_account_issues(cfg)} == {ADMIN_USERNAME, ADMIN_PASSWORD}
    cfg.set_value(ADMIN_USERNAME, 'analyst')
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    assert admin_account_issues(cfg) == []
    assert {i.key for i in validate_required(cfg)}.isdisjoint({ADMIN_USERNAME, ADMIN_PASSWORD})


def test_stored_admin_password_satisfies_validation():
    cfg = MalcolmConfig()
    cfg._note_stored_secrets({'MALCOLM_PASSWORD': base64.b64encode(sha512_crypt('x' * 8).encode()).decode()})
    assert admin_account_issues(cfg) == []


def test_admin_account_not_required_without_authentication():
    cfg = MalcolmConfig()
    cfg.set_value('authMode', 'no_authentication')
    assert admin_account_issues(cfg) == []
    cfg = MalcolmConfig()
    cfg.set_value('malcolmProfile', 'hedgehog')
    assert admin_account_issues(cfg) == []


def test_non_interactive_validation_can_leave_out_the_admin_account():
    issues = {i.key for i in validate_required(MalcolmConfig(), include_admin_account=False)}
    assert ADMIN_PASSWORD not in issues


@pytest.mark.parametrize(
    'username, password, missing',
    [('sensor', '', PRIMARY_PASSWORD), ('', 'secret', PRIMARY_USERNAME), ('sensor', 'secret', None), ('', '', None)],
)
def test_opensearch_account_needs_both(username, password, missing):
    cfg = MalcolmConfig()
    cfg.set_value('malcolmProfile', 'hedgehog')
    cfg.set_value(PRIMARY_USERNAME, username)
    cfg.set_value(PRIMARY_PASSWORD, password)
    issues = {i.key for i in validate_required(cfg, include_admin_account=False)}
    assert (PRIMARY_USERNAME in issues or PRIMARY_PASSWORD in issues) is (missing is not None)
    if missing:
        assert missing in issues


# ---------------------------------------------------------------------------------------------
# prompting (TUI/DUI) and display


def _ask(cfg, key, answers, confirm_clear=None):
    asked, messages = [], []
    replies = iter(answers)

    def ask_password(question, default=None, **kwargs):
        asked.append(question)
        return next(replies)

    with mock.patch.object(prompt_utils, 'InstallerAskForPassword', side_effect=ask_password), mock.patch.object(
        prompt_utils, 'InstallerDisplayMessage', side_effect=lambda m, **kw: messages.append(m)
    ), mock.patch.object(prompt_utils, 'InstallerYesOrNo', return_value=confirm_clear):
        result = prompt_utils.prompt_config_item_value(ui_mode=0, config_item=cfg.get_item(key), malcolm_config=cfg)
    return result, asked, messages


def test_new_password_is_confirmed():
    cfg = MalcolmConfig()
    result, asked, _ = _ask(cfg, ADMIN_PASSWORD, ['correct-horse', 'correct-horse'])
    assert result == 'correct-horse'
    assert len(asked) == 2 and asked[1].endswith('(again)')


def test_mismatched_confirmation_changes_nothing():
    cfg = MalcolmConfig()
    result, _, messages = _ask(cfg, ADMIN_PASSWORD, ['correct-horse', 'battery-staple'])
    assert result is None
    assert messages and "didn't match" in messages[0]


def test_write_only_blank_keeps_what_is_stored():
    cfg = MalcolmConfig()
    cfg._note_stored_secrets({'MALCOLM_PASSWORD': 'JDYkc2FsdCRoYXNo'})
    result, asked, _ = _ask(cfg, ADMIN_PASSWORD, [''])
    assert result is None
    assert 'one is set; leave blank to keep it' in asked[0]


def test_write_only_prompt_says_when_none_is_set():
    result, asked, _ = _ask(MalcolmConfig(), ADMIN_PASSWORD, [''])
    assert result is None
    assert 'none is set yet' in asked[0]


def test_unchanged_readable_secret_is_not_confirmed_again():
    cfg = MalcolmConfig()
    cfg.set_value('authArkimePasswordSecret', 'same')
    # without interaction the prompt hands back the current value; that's not a new value
    result, asked, _ = _ask(cfg, 'authArkimePasswordSecret', ['same'])
    assert result == 'same' and len(asked) == 1


def test_menu_display_of_write_only_secret():
    cfg = MalcolmConfig()
    item = cfg.get_item(ADMIN_PASSWORD)
    assert ValueFormatter.format_item_value(cfg, ADMIN_PASSWORD, item) == '(not set)'
    cfg._note_stored_secrets({'MALCOLM_PASSWORD': 'JDYkc2FsdCRoYXNo'})
    assert ValueFormatter.format_item_value(cfg, ADMIN_PASSWORD, item) == '(set)'
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    assert ValueFormatter.format_item_value(cfg, ADMIN_PASSWORD, item) == '********'
    cfg.set_value('authArkimePasswordSecret', 'abc')
    arkime = cfg.get_item('authArkimePasswordSecret')
    assert ValueFormatter.format_item_value(cfg, 'authArkimePasswordSecret', arkime) == '********'


# ---------------------------------------------------------------------------------------------
# saving with the provisioning step


def test_new_admin_password_saved(malcolm_dir):
    paths = _paths(malcolm_dir)
    cfg = _load(malcolm_dir)
    cfg.set_value(ADMIN_USERNAME, 'analyst')
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    assert _provision(cfg, malcolm_dir)[ADMIN].status == ProvisionStatus.CREATED

    stored = admin_password_hash(paths)
    assert stored.startswith('$6$')
    assert sha512_crypt('correct-horse', stored.split('$')[2]) == stored
    assert htpasswd_hash(paths.htpasswd, 'analyst') == stored
    assert admin_username(paths) == 'analyst'
    assert _load(malcolm_dir).is_secret_stored(ADMIN_PASSWORD)


def test_nothing_to_save_without_changes(malcolm_dir):
    set_admin_credentials(_paths(malcolm_dir), 'analyst', password='correct-horse')
    before = (malcolm_dir[1] / 'auth.env').read_text()
    assert _provision(_load(malcolm_dir), malcolm_dir)[ADMIN].status == ProvisionStatus.PRESENT
    assert (malcolm_dir[1] / 'auth.env').read_text() == before


def test_new_username_alone_renames(malcolm_dir):
    paths = _paths(malcolm_dir)
    set_admin_credentials(paths, 'analyst', password='correct-horse')
    stored = admin_password_hash(paths)
    cfg = _load(malcolm_dir)
    cfg.set_value(ADMIN_USERNAME, 'administrator')
    assert _provision(cfg, malcolm_dir)[ADMIN].status == ProvisionStatus.CREATED
    assert admin_username(paths) == 'administrator'
    assert htpasswd_hash(paths.htpasswd, 'administrator') == stored
    assert htpasswd_hash(paths.htpasswd, 'analyst') is None


def test_new_username_without_any_password_fails_clearly(malcolm_dir):
    cfg = _load(malcolm_dir)
    cfg.set_value(ADMIN_USERNAME, 'administrator')
    result = _provision(cfg, malcolm_dir)[ADMIN]
    assert result.status == ProvisionStatus.FAILED
    assert 'password' in result.detail


def test_dry_run_saves_nothing(malcolm_dir):
    cfg = _load(malcolm_dir)
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    assert _provision(cfg, malcolm_dir, dry_run=True)[ADMIN].status == ProvisionStatus.WOULD_CREATE
    assert admin_password_hash(_paths(malcolm_dir)) is None


def _remote_primary(cfg):
    cfg.set_value('opensearchPrimaryMode', 'opensearch-remote')
    cfg.set_value('opensearchPrimaryUrl', 'https://os.example.org:9200')


def test_opensearch_account_saved_and_cleared(malcolm_dir):
    tmp_path, _ = malcolm_dir
    curlrc = str(tmp_path / '.opensearch.primary.curlrc')
    cfg = MalcolmConfig()
    _remote_primary(cfg)
    cfg.set_value('opensearchPrimarySslVerify', True)
    cfg.set_value(PRIMARY_USERNAME, 'malcolm')
    cfg.set_value(PRIMARY_PASSWORD, 'p@ss:word')
    assert _provision(cfg, malcolm_dir)[PRIMARY].status == ProvisionStatus.CREATED
    assert read_curlrc(curlrc) == ('malcolm', 'p@ss:word', True)
    assert oct(os.stat(curlrc).st_mode & 0o777) == oct(0o600)

    # unchanged: nothing to do
    assert _provision(cfg, malcolm_dir)[PRIMARY].status == ProvisionStatus.PRESENT

    # SSL verification is part of what's saved
    cfg.set_value('opensearchPrimarySslVerify', False)
    assert _provision(cfg, malcolm_dir)[PRIMARY].status == ProvisionStatus.CREATED
    assert read_curlrc(curlrc) == ('malcolm', 'p@ss:word', False)

    cfg.set_value(PRIMARY_USERNAME, '')
    cfg.set_value(PRIMARY_PASSWORD, '')
    assert _provision(cfg, malcolm_dir)[PRIMARY].status == ProvisionStatus.CREATED
    assert read_curlrc(curlrc) == ('', '', False)


def test_hedgehog_primary_account(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = MalcolmConfig()
    cfg.set_value('malcolmProfile', 'hedgehog')
    cfg.set_value(PRIMARY_USERNAME, 'sensor')
    cfg.set_value(PRIMARY_PASSWORD, 'secret')
    results = _provision(cfg, malcolm_dir)
    assert results[PRIMARY].status == ProvisionStatus.CREATED
    assert ADMIN not in results
    assert read_curlrc(str(tmp_path / '.opensearch.primary.curlrc'))[:2] == ('sensor', 'secret')


def test_local_primary_never_overwritten_with_account_settings(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = MalcolmConfig()  # local primary OpenSearch
    cfg.set_value(PRIMARY_USERNAME, 'leftover')
    results = _provision(cfg, malcolm_dir)
    assert PRIMARY not in results
    assert read_curlrc(str(tmp_path / '.opensearch.primary.curlrc'))[0] == 'malcolm_internal'


def test_secondary_account(malcolm_dir):
    tmp_path, _ = malcolm_dir
    cfg = MalcolmConfig()
    assert SECONDARY not in _provision(cfg, malcolm_dir)
    cfg.set_value('secondaryDocumentStore', True)
    cfg.set_value('opensearchSecondaryMode', 'elasticsearch-remote')
    cfg.set_value('opensearchSecondaryUrl', 'https://es.example.org:9200')
    cfg.set_value(SECONDARY_USERNAME, 'elastic')
    cfg.set_value(SECONDARY_PASSWORD, 'changeme')
    assert _provision(cfg, malcolm_dir)[SECONDARY].status == ProvisionStatus.CREATED
    assert read_curlrc(str(tmp_path / '.opensearch.secondary.curlrc'))[:2] == ('elastic', 'changeme')


def test_settings_file_round_trip_never_carries_the_admin_password(tmp_path):
    from scripts.installer.core.install_context import InstallContext
    from scripts.installer.utils.settings_file_handler import SettingsFileHandler

    cfg = MalcolmConfig()
    cfg.set_value(ADMIN_PASSWORD, 'correct-horse')
    SettingsFileHandler(cfg, InstallContext()).save_to_file(str(tmp_path / 'settings.json'))
    text = (tmp_path / 'settings.json').read_text()
    assert ADMIN_PASSWORD not in text and 'correct-horse' not in text

    # but a password written into a settings file by hand (or a script) is imported
    import json

    data = json.loads(text)
    data['configuration'][ADMIN_PASSWORD] = 'battery-staple'
    (tmp_path / 'settings.json').write_text(json.dumps(data))
    imported = MalcolmConfig()
    missing = SettingsFileHandler(imported, InstallContext()).load_from_file(str(tmp_path / 'settings.json'))
    assert imported.get_value(ADMIN_PASSWORD) == 'battery-staple'
    assert ADMIN_PASSWORD not in missing['missing_configuration']


def test_admin_metadata_directory_created(malcolm_dir):
    tmp_path, _ = malcolm_dir
    (tmp_path / 'htadmin').rmdir()
    set_admin_credentials(_paths(malcolm_dir), 'analyst', password='correct-horse')
    assert (tmp_path / 'htadmin' / 'metadata').is_file()

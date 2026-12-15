#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The OpenSearch Alerting email sender account: settings, validation, and storing it in
OpenSearch's keystore in the provisioning step's "containers" phase."""

import json
from unittest import mock

import pytest

from scripts import malcolm_auth
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_RUNTIME_BIN
from scripts.installer.actions import auth_provisioning
from scripts.installer.actions.auth_provisioning import (
    ProvisionStatus,
    compose_context_for,
    provision_auth_files,
)
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import validate_required
from scripts.installer.utils.settings_file_handler import SettingsFileHandler
from scripts.malcolm_auth import ComposeContext, valid_email_sender

SENDER, USERNAME, PASSWORD = 'authEmailSender', 'authEmailUsername', 'authEmailPassword'
EMAIL = 'OpenSearch Alerting email sender account (OpenSearch keystore)'


def _with_email(cfg=None, sender='alerts', username='alerts@example.org', password='app-password'):
    cfg = cfg or MalcolmConfig()
    cfg.set_value(SENDER, sender)
    cfg.set_value(USERNAME, username)
    cfg.set_value(PASSWORD, password)
    return cfg


def _ctx(tmp_path):
    return ComposeContext(
        malcolm_path=str(tmp_path),
        config_dir=str(tmp_path / 'config'),
        compose_file=str(tmp_path / 'docker-compose.yml'),
        compose_profile='malcolm',
        compose_bin=['docker', 'compose'],
        docker_bin='docker',
        compose_yaml={},
    )


def _provision(cfg, tmp_path, **kwargs):
    (tmp_path / 'config').mkdir(exist_ok=True)
    return {
        r.name: r
        for r in provision_auth_files(cfg, str(tmp_path / 'config'), malcolm_path=str(tmp_path), **kwargs)
    }


# ---------------------------------------------------------------------------------------------
# settings


def test_only_with_a_local_opensearch():
    cfg = MalcolmConfig()
    assert all(cfg.is_item_visible(k) for k in (SENDER, USERNAME, PASSWORD))
    cfg.set_value('opensearchPrimaryMode', 'opensearch-remote')
    assert not any(cfg.is_item_visible(k) for k in (SENDER, USERNAME, PASSWORD))
    cfg = MalcolmConfig()
    cfg.set_value('malcolmProfile', 'hedgehog')
    assert not cfg.is_item_visible(SENDER)


def test_sender_names():
    assert valid_email_sender('alerts') and valid_email_sender('ops_team-2')
    assert not valid_email_sender('has space') and not valid_email_sender('a.b') and not valid_email_sender('')
    assert MalcolmConfig().get_item(SENDER).validator('')  # blank: nothing to store


def test_all_three_or_none():
    blank = _with_email(sender='', username='', password='')
    assert not ({SENDER, USERNAME, PASSWORD} & {i.key for i in validate_required(blank, False)})
    issues = {i.key for i in validate_required(_with_email(password=''), include_admin_account=False)}
    assert PASSWORD in issues and SENDER not in issues
    assert not ({SENDER, USERNAME, PASSWORD} & {i.key for i in validate_required(_with_email(), False)})


def test_never_exported(tmp_path):
    cfg = _with_email()
    SettingsFileHandler(cfg, InstallContext()).save_to_file(str(tmp_path / 'settings.json'))
    text = (tmp_path / 'settings.json').read_text()
    assert 'app-password' not in text and SENDER not in json.loads(text)['configuration']


# ---------------------------------------------------------------------------------------------
# provisioning


def test_files_phase_leaves_it_alone(tmp_path):
    with mock.patch.object(auth_provisioning, 'store_email_sender_credentials') as store, mock.patch.object(
        malcolm_auth, 'openssl_self_signed_keygen', return_value=[]
    ):
        assert EMAIL not in _provision(_with_email(), tmp_path)
    store.assert_not_called()


def test_stored_in_the_containers_phase(tmp_path):
    ctx = _ctx(tmp_path)
    with mock.patch.object(auth_provisioning, 'service_image_available', return_value=True), mock.patch.object(
        auth_provisioning, 'store_email_sender_credentials', return_value=(True, [])
    ) as store, mock.patch.object(auth_provisioning, 'service_running', return_value=False):
        results = _provision(_with_email(), tmp_path, phase='containers', compose_context=ctx)
    assert results[EMAIL].status == ProvisionStatus.CREATED
    store.assert_called_once_with(ctx, 'alerts', 'alerts@example.org', 'app-password')


def test_restart_reminder_when_opensearch_is_running(tmp_path):
    with mock.patch.object(auth_provisioning, 'service_image_available', return_value=True), mock.patch.object(
        auth_provisioning, 'store_email_sender_credentials', return_value=(True, [])
    ), mock.patch.object(auth_provisioning, 'service_running', return_value=True), mock.patch.object(
        auth_provisioning.InstallerLogger, 'warning'
    ) as warning:
        _provision(_with_email(), tmp_path, phase='containers', compose_context=_ctx(tmp_path))
    assert any('restart Malcolm' in str(c.args[0]) for c in warning.call_args_list)


def test_without_the_image_it_says_what_to_do(tmp_path):
    with mock.patch.object(auth_provisioning, 'service_image_available', return_value=False), mock.patch.object(
        auth_provisioning, 'store_email_sender_credentials'
    ) as store:
        result = _provision(_with_email(), tmp_path, phase='containers', compose_context=_ctx(tmp_path))[EMAIL]
    assert result.status == ProvisionStatus.FAILED and 'auth_setup' in result.detail
    store.assert_not_called()


def test_without_a_container_runtime(tmp_path):
    result = _provision(_with_email(), tmp_path, phase='containers', compose_context=None)[EMAIL]
    assert result.status == ProvisionStatus.FAILED


def test_runtime_only_probed_when_theres_work(tmp_path):
    factory = mock.Mock(return_value=None)
    results = _provision(MalcolmConfig(), tmp_path, phase='containers', compose_context=factory)
    assert results[EMAIL].status == ProvisionStatus.PRESENT
    factory.assert_not_called()


def test_dry_run(tmp_path):
    with mock.patch.object(auth_provisioning, 'store_email_sender_credentials') as store:
        results = _provision(_with_email(), tmp_path, phase='containers', dry_run=True)
    assert results[EMAIL].status == ProvisionStatus.WOULD_CREATE
    store.assert_not_called()


# ---------------------------------------------------------------------------------------------
# the container runtime


def test_compose_context(tmp_path):
    compose_file = tmp_path / 'docker-compose.yml'
    compose_file.write_text('services:\n  opensearch:\n    image: ghcr.io/idaholab/malcolm/opensearch:26.12.1\n')
    cfg = MalcolmConfig()
    # the runtime's default comes from MALCOLM_CONTAINER_RUNTIME (read when the installer's modules
    #   are imported), so this test sets it rather than depending on the caller's environment
    cfg.set_value(KEY_CONFIG_ITEM_RUNTIME_BIN, 'docker')
    with mock.patch('scripts.installer.actions.shared.discover_compose_command', return_value=['docker', 'compose']):
        ctx = compose_context_for(
            cfg, str(tmp_path / 'config'), str(compose_file), platform=None, malcolm_path=str(tmp_path)
        )
    assert ctx.compose_bin == ['docker', 'compose'] and ctx.docker_bin == 'docker'
    assert ctx.compose_yaml['services']['opensearch']['image'].endswith(':26.12.1')
    assert malcolm_auth.service_image_name(ctx, 'opensearch') == 'ghcr.io/idaholab/malcolm/opensearch:26.12.1'

    with mock.patch('scripts.installer.actions.shared.discover_compose_command', return_value=None):
        assert compose_context_for(cfg, str(tmp_path), str(compose_file), platform=None) is None
    with mock.patch('scripts.installer.actions.shared.discover_compose_command', return_value=['docker', 'compose']):
        assert compose_context_for(cfg, str(tmp_path), str(tmp_path / 'missing.yml'), platform=None) is None


def test_service_image_available(tmp_path):
    (tmp_path / 'docker-compose.yml').write_text('    image: ghcr.io/idaholab/malcolm/opensearch:26.12.1\n')
    ctx = _ctx(tmp_path)
    with mock.patch.object(malcolm_auth, 'run_process', return_value=(0, [])) as run:
        assert malcolm_auth.service_image_available(ctx, 'opensearch')
    assert run.call_args.args[0] == ['docker', 'image', 'inspect', 'ghcr.io/idaholab/malcolm/opensearch:26.12.1']
    with mock.patch.object(malcolm_auth, 'run_process', return_value=(1, [])):
        assert not malcolm_auth.service_image_available(ctx, 'opensearch')
    assert not malcolm_auth.service_image_available(ctx, 'nonexistent')

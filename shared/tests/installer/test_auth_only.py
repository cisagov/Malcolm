#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""install.py --auth: configuring authentication alone, on the existing configuration."""

import os

import pytest

from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_NETBOX_TOKEN,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
    KEY_CONFIG_ITEM_PCAP_IFACE,
)
from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import validate_required
from scripts.installer.utils.env_file_utils import write_configuration_files
from scripts.installer.utils.settings_scope import env_var_is_auth

try:
    from dotenv import dotenv_values
except ImportError:  # pragma: no cover
    dotenv_values = None


CREDENTIALS = (
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
    KEY_CONFIG_ITEM_NETBOX_TOKEN,
)


def test_credentials_move_to_the_authentication_tab():
    cfg = MalcolmConfig()
    before = {key: cfg.get_item(key).ui_parent for key in CREDENTIALS}
    assert KEY_MENU_ITEM_AUTHENTICATION not in before.values()

    cfg.enable_auth_only("context")
    assert cfg.auth_only and cfg.context_note == "context"
    for key in CREDENTIALS:
        assert cfg.get_item(key).ui_parent == KEY_MENU_ITEM_AUTHENTICATION
        assert cfg.get_item(key).sort_priority >= 80  # after the tab's own settings

    # other configurations are unaffected
    assert {key: MalcolmConfig().get_item(key).ui_parent for key in CREDENTIALS} == before


def test_credentials_keep_their_visibility_rules():
    cfg = MalcolmConfig()
    cfg.enable_auth_only()
    assert not cfg.is_item_visible(KEY_CONFIG_ITEM_NETBOX_TOKEN)
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, "remote")
    assert cfg.is_item_visible(KEY_CONFIG_ITEM_NETBOX_TOKEN)
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, "hedgehog")
    assert cfg.is_item_visible(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME)


def test_only_authentication_issues_are_reported():
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, "hedgehog")
    cfg.set_value(KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC, True)
    cfg.set_value(KEY_CONFIG_ITEM_PCAP_IFACE, [])
    cfg.set_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME, "sensor")  # but no password
    issues = {i.key for i in validate_required(cfg, include_admin_account=False)}
    assert KEY_CONFIG_ITEM_PCAP_IFACE in issues

    cfg.enable_auth_only()
    issues = {i.key for i in validate_required(cfg, include_admin_account=False)}
    assert KEY_CONFIG_ITEM_PCAP_IFACE not in issues
    assert "opensearchPrimaryPassword" in issues


@pytest.mark.skipif(dotenv_values is None, reason="python-dotenv not available")
def test_only_authentication_variables_are_written(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    MalcolmConfig().generate_env_files(str(config_dir))
    zeek_before = (config_dir / "zeek.env").read_text()

    cfg = MalcolmConfig()
    cfg.load_from_env_files(str(config_dir))
    cfg.set_value("authMode", "keycloak")
    cfg.set_value("authKeycloakUrl", "https://sso.example.org")
    cfg.set_value("nginxSSL", False)
    cfg.set_value("pcapNodeName", "changed")
    mapper = cfg.get_env_mapper()
    write_configuration_files(
        cfg,
        str(config_dir),
        env_var_filter=lambda file_name, variable: env_var_is_auth(file_name, variable, mapper),
    )

    assert dotenv_values(config_dir / "auth-common.env")["NGINX_AUTH_MODE"] == "keycloak"
    assert dotenv_values(config_dir / "keycloak.env")["KEYCLOAK_AUTH_URL"] == "https://sso.example.org"
    assert dotenv_values(config_dir / "nginx.env")["NGINX_SSL"] == "true"
    assert (config_dir / "zeek.env").read_text() == zeek_before
    assert all(value != "changed" for value in dotenv_values(config_dir / "process.env").values())


def test_context_note():
    import scripts.install as install

    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, "remote")
    note = install.auth_context_note(cfg)
    assert "NetBox: remote" in note and "opensearch-local" in note
    assert "./scripts/configure" in note

    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, "hedgehog")
    cfg.set_value("opensearchPrimaryUrl", "https://malcolm.example.org:9200")
    assert "https://malcolm.example.org:9200" in install.auth_context_note(cfg)


def test_menu_is_just_the_authentication_tab(monkeypatch):
    import scripts.install as install

    seen = []

    class _UI:
        def run_configuration_menu(self, malcolm_config, install_context, main_menu_keys, debug_mode):
            seen.append(list(main_menu_keys))
            return True

    monkeypatch.setattr(install, "validate_required", lambda cfg: [])
    cfg = MalcolmConfig()
    assert install.run_interactive_configuration(_UI(), cfg, InstallContext(), False) is True
    cfg.enable_auth_only()
    assert install.run_interactive_configuration(_UI(), cfg, InstallContext(), False) is True
    assert seen[0] != [KEY_MENU_ITEM_AUTHENTICATION]
    assert seen[1] == [KEY_MENU_ITEM_AUTHENTICATION]

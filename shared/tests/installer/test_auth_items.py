#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The Authentication tab's settings: visibility, .env mapping, validation, and how secrets are
prompted for and displayed."""

import os
from unittest import mock

import pytest

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET,
    KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
    KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
    KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_NETBOX_TOKEN,
)
from scripts.installer.configs.constants.menu_item_keys import (
    KEY_MENU_ITEM_AUTHENTICATION,
    KEY_MENU_ITEM_AUTHENTICATION_ARKIME,
    KEY_MENU_ITEM_RUNTIME_SETTINGS,
)
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import validate_required
from scripts.installer.ui.shared import prompt_utils
from scripts.installer.ui.shared.menu_builder import ValueFormatter
from scripts.installer.utils.summary_utils import build_configuration_summary_items, format_summary_value
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM

TOKEN = '0123456789abcdef0123456789abcdef01234567'

AUTH_KEYS = (
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
    KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
    KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET,
    KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
)

KEYCLOAK_COMMON = {
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
    KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
}
ARKIME = {KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET, KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN}


def _visible_auth_items(cfg):
    return {k for k in AUTH_KEYS if cfg.is_item_visible(k)}


# ---------------------------------------------------------------------------------------------
# menus and visibility


def test_authentication_tab_follows_runtime():
    assert MAIN_MENU_ITEM_KEYS.index(KEY_MENU_ITEM_AUTHENTICATION) == (
        MAIN_MENU_ITEM_KEYS.index(KEY_MENU_ITEM_RUNTIME_SETTINGS) + 1
    )


@pytest.mark.parametrize(
    'mode, expected',
    [
        ('basic', {KEY_CONFIG_ITEM_AUTH_MODE} | ARKIME),
        ('no_authentication', {KEY_CONFIG_ITEM_AUTH_MODE} | ARKIME),
        ('ldap', {KEY_CONFIG_ITEM_AUTH_MODE, KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS} | ARKIME),
        (
            'keycloak',
            {KEY_CONFIG_ITEM_AUTH_MODE}
            | KEYCLOAK_COMMON
            | {KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER, KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD}
            | ARKIME,
        ),
        (
            'keycloak_remote',
            {KEY_CONFIG_ITEM_AUTH_MODE} | KEYCLOAK_COMMON | {KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY} | ARKIME,
        ),
    ],
)
def test_visibility_by_auth_mode(mode, expected):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, mode)
    assert _visible_auth_items(cfg) == expected
    assert cfg.is_menu_item_visible(KEY_MENU_ITEM_AUTHENTICATION_ARKIME)


def test_method_settings_nest_under_the_method():
    # The GUI flattens sub-menus into the tab and shows settings whose condition is false greyed
    #   out, so settings that only apply to some methods hang off the method itself (like NetBox
    #   mode's): the GUI keeps them in the method's expandable container, collapsed until one applies.
    cfg = MalcolmConfig()
    children = [
        k for k in AUTH_KEYS if (k != KEY_CONFIG_ITEM_AUTH_MODE) and (k not in ARKIME)
    ]
    for key in children:
        assert cfg.get_item(key).ui_parent == KEY_CONFIG_ITEM_AUTH_MODE, key
    assert cfg.get_item(KEY_CONFIG_ITEM_AUTH_MODE).ui_parent == KEY_MENU_ITEM_AUTHENTICATION
    for key in ARKIME:
        assert cfg.get_item(key).ui_parent == KEY_MENU_ITEM_AUTHENTICATION_ARKIME
    # LDAP first, then Keycloak, then the group/role requirements
    by_priority = sorted(children, key=lambda k: cfg.get_item(k).sort_priority)
    assert by_priority[0] == KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS
    assert by_priority[-3:] == [
        KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
        KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
        KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
    ]


def test_hedgehog_sees_only_arkime():
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'keycloak')
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    assert _visible_auth_items(cfg) == ARKIME
    assert cfg.is_menu_item_visible(KEY_MENU_ITEM_AUTHENTICATION)
    assert cfg.is_menu_item_visible(KEY_MENU_ITEM_AUTHENTICATION_ARKIME)


@pytest.mark.parametrize('mode', ['disabled', 'local', 'remote'])
def test_netbox_token_beside_the_remote_url(mode):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, mode)
    assert cfg.is_item_visible(KEY_CONFIG_ITEM_NETBOX_TOKEN) is (mode == 'remote')
    assert cfg.get_item(KEY_CONFIG_ITEM_NETBOX_TOKEN).ui_parent == KEY_CONFIG_ITEM_NETBOX_MODE
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    assert not cfg.is_item_visible(KEY_CONFIG_ITEM_NETBOX_TOKEN)


def test_netbox_token_validator():
    validator = MalcolmConfig().get_item(KEY_CONFIG_ITEM_NETBOX_TOKEN).validator
    assert validator(TOKEN)
    assert validator('')
    assert not validator('not-a-token')


# ---------------------------------------------------------------------------------------------
# validation


@pytest.mark.parametrize('mode', ['keycloak', 'keycloak_remote'])
def test_keycloak_requires_realm_redirect_and_url(mode):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, mode)
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM, '')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI, '')
    issues = {i.key for i in validate_required(cfg)}
    assert {
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    } <= issues

    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM, 'malcolm')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI, '/index.html')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL, 'https://malcolm.example.org/keycloak')
    assert not ({i.key for i in validate_required(cfg)} & KEYCLOAK_COMMON)


def test_keycloak_fields_not_required_otherwise():
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'basic')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM, '')
    assert KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM not in {i.key for i in validate_required(cfg)}


# ---------------------------------------------------------------------------------------------
# .env files


EXPECTED_ENV = {
    KEY_CONFIG_ITEM_AUTH_MODE: ('auth-common.env', 'NGINX_AUTH_MODE'),
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS: ('nginx.env', 'NGINX_LDAP_TLS_STUNNEL'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM: ('keycloak.env', 'KEYCLOAK_AUTH_REALM'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI: ('keycloak.env', 'KEYCLOAK_AUTH_REDIRECT_URI'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL: ('keycloak.env', 'KEYCLOAK_AUTH_URL'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY: ('keycloak.env', 'KEYCLOAK_SSL_VERIFY'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID: ('keycloak.env', 'KEYCLOAK_CLIENT_ID'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET: ('keycloak.env', 'KEYCLOAK_CLIENT_SECRET'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER: ('keycloak.env', 'KC_BOOTSTRAP_ADMIN_USERNAME'),
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD: ('keycloak.env', 'KC_BOOTSTRAP_ADMIN_PASSWORD'),
    KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP: ('auth-common.env', 'NGINX_REQUIRE_GROUP'),
    KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE: ('auth-common.env', 'NGINX_REQUIRE_ROLE'),
    KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS: ('auth-common.env', 'ROLE_BASED_ACCESS'),
    KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET: ('arkime-secret.env', 'ARKIME_PASSWORD_SECRET'),
    KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN: ('arkime-secret.env', 'ARKIME_WISE_CONFIG_PIN_CODE'),
    KEY_CONFIG_ITEM_NETBOX_TOKEN: ('netbox-secret.env', 'NETBOX_TOKEN'),
}


def test_env_mapping():
    mapper = MalcolmConfig().get_env_mapper()
    for item_key, (file_name, variable) in EXPECTED_ENV.items():
        env_var = mapper.env_var_by_map_key[variable]
        assert (env_var.file_name, env_var.config_items) == (file_name, [item_key]), item_key


def test_env_round_trip(tmp_path):
    values = {
        KEY_CONFIG_ITEM_AUTH_MODE: 'keycloak_remote',
        KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS: True,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM: 'malcolm',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI: '/dashboards/',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL: 'https://sso.example.org',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY: True,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID: 'malcolm-client',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET: 's3cr3t-value_with.punct!',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER: 'bootstrap',
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD: 'b00tstrap',
        KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP: 'analysts,admins',
        KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE: 'malcolm_user',
        KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS: True,
        KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET: 'arkime-secret',
        KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN: '8675309',
        KEY_CONFIG_ITEM_NETBOX_MODE: 'remote',
        KEY_CONFIG_ITEM_NETBOX_TOKEN: TOKEN,
    }
    cfg = MalcolmConfig()
    for key, value in values.items():
        cfg.set_value(key, value)
    cfg.generate_env_files(str(tmp_path))

    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(tmp_path))
    assert {key: loaded.get_value(key) for key in values} == values


@pytest.mark.parametrize(
    'written, expected',
    [('true', 'basic'), ('false', 'ldap'), ('TRUE', 'basic'), ('keycloak', 'keycloak'), ('basic', 'basic')],
)
def test_legacy_auth_mode_values(tmp_path, written, expected):
    # NGINX_AUTH_MODE used to be NGINX_BASIC_AUTH ("true" for basic, "false" for LDAP), and
    #   control.py copies an old value over unchanged
    MalcolmConfig().generate_env_files(str(tmp_path))
    auth_common = tmp_path / 'auth-common.env'
    auth_common.write_text(auth_common.read_text().replace('NGINX_AUTH_MODE=basic', f'NGINX_AUTH_MODE={written}'))
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(tmp_path))
    assert loaded.get_value(KEY_CONFIG_ITEM_AUTH_MODE) == expected


# ---------------------------------------------------------------------------------------------
# prompting for secrets (TUI and DUI)


def _prompt(item, typed, confirm=None):
    asked = []

    def yes_or_no(question, **kwargs):
        asked.append(question)
        return confirm

    with mock.patch.object(prompt_utils, 'InstallerAskForPassword', return_value=typed), mock.patch.object(
        prompt_utils, 'InstallerYesOrNo', side_effect=yes_or_no
    ):
        result = prompt_utils.prompt_config_item_value(ui_mode=0, config_item=item)
    return result, asked


def _item(key, value):
    cfg = MalcolmConfig()
    cfg.set_value(key, value)
    return cfg.get_item(key)


def test_new_value_replaces():
    assert _prompt(_item(KEY_CONFIG_ITEM_NETBOX_TOKEN, TOKEN), 'f' * 40) == ('f' * 40, [])


def test_blank_keeps_a_value_that_cannot_be_blank():
    # the NetBox token and the Arkime secret: blank can only mean "didn't change it"
    for key, value in ((KEY_CONFIG_ITEM_NETBOX_TOKEN, TOKEN), (KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET, 'x')):
        assert _prompt(_item(key, value), '') == (None, [])


@pytest.mark.parametrize(
    'key',
    [
        KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY,  # blank means unencrypted
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
        KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
    ],
)
def test_blank_clears_only_when_confirmed(key):
    item = _item(key, 'secret')
    result, asked = _prompt(item, '', confirm=True)
    assert result == ''
    assert asked == [f'You left {item.label} blank.']
    assert _prompt(item, '', confirm=False)[0] is None


def test_blank_with_nothing_set():
    assert _prompt(_item(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET, ''), '') == ('', [])
    assert _prompt(_item(KEY_CONFIG_ITEM_NETBOX_TOKEN, ''), '') == (None, [])


def test_non_interactive_returns_current_value():
    # without interaction, the password prompt hands back its default: the current value
    item = _item(KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY, 'infected')
    with mock.patch.object(
        prompt_utils, 'InstallerAskForPassword', side_effect=lambda q, default=None, **kw: default
    ), mock.patch.object(prompt_utils, 'InstallerYesOrNo', side_effect=AssertionError('no confirmation expected')):
        assert prompt_utils.prompt_config_item_value(ui_mode=0, config_item=item) == 'infected'


def test_prompt_mentions_keeping_the_current_value():
    item = _item(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET, 'secret')
    with mock.patch.object(prompt_utils, 'InstallerAskForPassword', return_value='new') as ask:
        prompt_utils.prompt_config_item_value(ui_mode=0, config_item=item)
    first_prompt = ask.call_args_list[0].args[0]
    assert 'press Enter to keep the current value' in first_prompt
    assert 'secret' not in first_prompt.replace('Secret', '')


# ---------------------------------------------------------------------------------------------
# displaying secrets


def test_value_formatter_masks_secrets_by_flag():
    assert ValueFormatter.format_config_value('NetBox Token', TOKEN, secret=True) == '********'
    assert ValueFormatter.format_config_value('NetBox Token', TOKEN) == TOKEN
    assert format_summary_value('Keycloak Client Secret', 'abc', secret=True) == '********'
    # labels mentioning a password are still masked without the flag
    assert ValueFormatter.format_config_value('Some Password', 'abc') == '********'


def test_summary_masks_secrets(tmp_path):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_MODE, 'remote')
    cfg.set_value(KEY_CONFIG_ITEM_NETBOX_TOKEN, TOKEN)
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'keycloak')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET, 'client-secret')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN, '8675309')
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID, 'malcolm-client')
    summary = dict(build_configuration_summary_items(cfg, str(tmp_path)))
    for key in (KEY_CONFIG_ITEM_NETBOX_TOKEN, KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET, KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN):
        assert summary[cfg.get_item(key).label] == '********'
    assert summary[cfg.get_item(KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID).label] == 'malcolm-client'
    text = repr(summary)
    for secret in (TOKEN, 'client-secret', '8675309'):
        assert secret not in text


@pytest.mark.parametrize(
    'key',
    [
        KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY,
        KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
        KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    ],
)
def test_all_digit_strings_load_as_strings(tmp_path, key):
    # "12345678" is a perfectly good password; it must not come back as the number 12345678
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_AUTH_MODE, 'keycloak')
    cfg.set_value(key, '12345678')
    cfg.generate_env_files(str(tmp_path))
    loaded = MalcolmConfig()
    loaded.load_from_env_files(str(tmp_path))
    assert loaded.get_value(key) == '12345678'
    assert key not in loaded.get_load_issues()

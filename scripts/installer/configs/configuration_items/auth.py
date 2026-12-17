#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.


"""Authentication configuration items for the Malcolm installer.

Who can log in to Malcolm and how: the authentication method, the Keycloak settings, the group/role
requirements and role-based access control, and the Arkime secrets. Credentials Malcolm uses to
reach other services (a remote NetBox's API token, a remote OpenSearch's account) are defined next
to those services' URLs instead.

These are the settings auth_setup asked for that live in .env files. Values the user can't read
back (the administrator password) and values Malcolm generates (internal passwords, certificates)
aren't here.
"""

import os

from scripts.installer.core.config_item import (
    ConfigItem,
    META_CONFIRM_ENABLE,
    META_CONFIRM_ENTRY,
    META_ONE_SHOT,
    META_WRITE_ONLY,
)
from scripts.installer.configs.constants.enums import NginxAuthMode
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME,
    KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET,
    KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
    KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER,
    KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    KEY_CONFIG_ITEM_AUTH_LDAP_SERVER_TYPE,
    KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
    KEY_CONFIG_ITEM_AUTH_REGENERATE,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_FWCERTS,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_KEYCLOAKDB,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_LOCALOS,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_NETBOX,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_POSTGRES,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_VALKEY,
    KEY_CONFIG_ITEM_AUTH_REGENERATE_WEBCERTS,
    KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
)
from scripts.installer.configs.constants.profile_scope_keys import META_ALLOWED_PROFILES
from scripts.malcolm_auth import (
    AuthPaths,
    existing_internal_secrets,
    PASSWORD_MAX_LEN,
    PASSWORD_MIN_LEN,
    USERNAME_MAX_LEN,
    USERNAME_MIN_LEN,
    valid_admin_password,
    valid_admin_username,
    valid_email_sender,
)
from scripts.malcolm_common import get_default_config_dir, get_malcolm_dir
from scripts.malcolm_constants import WidgetType, PROFILE_MALCOLM


def _is_str(x):
    return isinstance(x, str)


CONFIG_ITEM_AUTH_MODE = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_MODE,
    label="Authentication Method",
    default_value=NginxAuthMode.BASIC.value,
    choices=[x.value for x in NginxAuthMode],
    validator=lambda x: isinstance(x, str) and x in [v.value for v in NginxAuthMode],
    question=(
        "How users log in to Malcolm: basic (local accounts managed in Malcolm), ldap (an LDAP or"
        " Active Directory server), keycloak (Malcolm's embedded Keycloak), keycloak_remote (a"
        " Keycloak server elsewhere), or no_authentication (no login at all)"
    ),
    widget_type=WidgetType.SELECT,
    sort_priority=1,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

# The local administrator account (nginx/htpasswd and auth.env). Even with LDAP or Keycloak logins,
#   Hedgehogs and the file upload service authenticate with it.
CONFIG_ITEM_AUTH_ADMIN_USERNAME = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME,
    label="Administrator Username",
    default_value="admin",  # as in auth.env.example
    validator=lambda x: isinstance(x, str) and ((not x) or valid_admin_username(x)),
    question=(
        f"Username of Malcolm's local administrator account ({USERNAME_MIN_LEN} to {USERNAME_MAX_LEN}"
        " characters, starting with a letter; letters, digits, _, - and . allowed). Hedgehogs and the"
        " file upload service use this account even when users log in with LDAP or Keycloak"
    ),
    widget_type=WidgetType.TEXT,
    sort_priority=1,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_ADMIN_PASSWORD = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD,
    label="Administrator Password",
    default_value="",
    validator=lambda x: isinstance(x, str) and ((not x) or valid_admin_password(x)),
    question=(
        f"Password for the local administrator account ({PASSWORD_MIN_LEN} to {PASSWORD_MAX_LEN} characters)."
        " Only a hash of it is stored, so it can't be shown; leave it blank to keep the current one"
    ),
    widget_type=WidgetType.PASSWORD,
    sort_priority=2,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
        META_CONFIRM_ENTRY: True,
        META_WRITE_ONLY: "MALCOLM_PASSWORD",
    },
)

CONFIG_ITEM_AUTH_LDAP_START_TLS = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_LDAP_START_TLS,
    label="Use StartTLS for LDAP",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question=(
        "Connect to the LDAP server with StartTLS (usually port 3268)? Otherwise LDAPS (usually port"
        " 3269) is used. The server itself is configured in nginx/nginx_ldap.conf"
    ),
    widget_type=WidgetType.CHECKBOX,
    sort_priority=3,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_LDAP_SERVER_TYPE = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_LDAP_SERVER_TYPE,
    label="LDAP Server Type",
    default_value="winldap",
    choices=["winldap", "openldap"],
    validator=lambda x: x in ("winldap", "openldap"),
    question=(
        "Directory server the sample nginx/nginx_ldap.conf is written for: winldap (Active Directory)"
        " or openldap. Only used when that file is created; edit the file for your server afterward"
    ),
    widget_type=WidgetType.SELECT,
    sort_priority=4,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_ONE_SHOT: True},
)

# Keycloak ----------------------------------------------------------------------------------------

CONFIG_ITEM_AUTH_KEYCLOAK_REALM = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    label="Keycloak Realm",
    default_value="master",
    validator=_is_str,
    question="Keycloak realm Malcolm's users belong to",
    widget_type=WidgetType.TEXT,
    sort_priority=10,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    label="Keycloak Redirect URI",
    default_value="/index.html",
    validator=_is_str,
    question="Where Keycloak sends users after they log in",
    widget_type=WidgetType.TEXT,
    sort_priority=11,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_URL = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    label="Keycloak URL",
    default_value="",
    validator=_is_str,
    question="Keycloak's URL as users' browsers reach it (e.g., https://malcolm.example.org/keycloak)",
    widget_type=WidgetType.TEXT,
    sort_priority=12,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_SSL_VERIFY,
    label="Verify Keycloak SSL Certificate",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question="Require certificate validation for connections to the remote Keycloak server?",
    widget_type=WidgetType.CHECKBOX,
    sort_priority=13,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_ID,
    label="Keycloak Client ID",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="ID of the Keycloak client Malcolm uses",
    widget_type=WidgetType.TEXT,
    sort_priority=14,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_CLIENT_SECRET,
    label="Keycloak Client Secret",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="Secret of the Keycloak client Malcolm uses",
    widget_type=WidgetType.PASSWORD,
    sort_priority=15,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_CONFIRM_ENTRY: True},
)

CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_USER,
    label="Keycloak Bootstrap Admin Username",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question=(
        "Username of a temporary administrator the embedded Keycloak creates when it first starts,"
        " for setting up the realm and client"
    ),
    widget_type=WidgetType.TEXT,
    sort_priority=16,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_KEYCLOAK_BOOTSTRAP_PASSWORD,
    label="Keycloak Bootstrap Admin Password",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="Password of the embedded Keycloak's temporary administrator",
    widget_type=WidgetType.PASSWORD,
    sort_priority=17,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_CONFIRM_ENTRY: True},
)

# Authorization -----------------------------------------------------------------------------------

CONFIG_ITEM_AUTH_REQUIRE_GROUP = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_REQUIRE_GROUP,
    label="Required Groups",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question=(
        "Keycloak group(s) users must belong to, separated by commas; users must be in all of them"
        " (blank for none)"
    ),
    widget_type=WidgetType.TEXT,
    sort_priority=20,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_REQUIRE_ROLE = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_REQUIRE_ROLE,
    label="Required Roles",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question=(
        "Keycloak role(s) users must be assigned, separated by commas; users must have all of them"
        " (blank for none)"
    ),
    widget_type=WidgetType.TEXT,
    sort_priority=21,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_ROLE_BASED_ACCESS,
    label="Role-Based Access Control",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question=(
        "Limit what each user can do in Malcolm by their Keycloak roles? Otherwise every user who"
        " can log in has full access"
    ),
    widget_type=WidgetType.CHECKBOX,
    sort_priority=22,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM]},
)

# Arkime ------------------------------------------------------------------------------------------

CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_ARKIME_PASSWORD_SECRET,
    label="Arkime Password Hash Secret",
    default_value="",
    validator=_is_str,
    question=(
        "Secret Arkime uses to hash its passwords. It must be the same on Malcolm and on every"
        " Hedgehog that sends it data"
    ),
    widget_type=WidgetType.PASSWORD,
    metadata={META_CONFIRM_ENTRY: True},
    sort_priority=1,
)

CONFIG_ITEM_AUTH_ARKIME_WISE_PIN = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_ARKIME_WISE_PIN,
    label="Arkime WISE Config Code",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="PIN for the Arkime WISE plugin's configuration page (change it if you use that page)",
    widget_type=WidgetType.PASSWORD,
    metadata={META_CONFIRM_ENTRY: True},
    sort_priority=2,
)


# Email alert sender ------------------------------------------------------------------------------
#   An OpenSearch Alerting email account, stored in the local OpenSearch's keystore (which can't be
#   read back). Requests for this run: fill in all three to add or replace that sender's account;
#   what's stored is kept otherwise. Saved once OpenSearch's image is on this host.

CONFIG_ITEM_AUTH_EMAIL_SENDER = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER,
    label="Email Sender Name",
    default_value="",
    accept_blank=True,
    validator=lambda x: isinstance(x, str) and ((not x) or valid_email_sender(x)),
    question=(
        "Name of the OpenSearch Alerting email sender to store an account for (letters, digits, _ and -)."
        " Leave the email sender settings blank to keep what OpenSearch's keystore already has"
    ),
    widget_type=WidgetType.TEXT,
    sort_priority=1,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_ONE_SHOT: True},
)

CONFIG_ITEM_AUTH_EMAIL_USERNAME = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME,
    label="Email Account Username",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="Username of the email account that sender uses",
    widget_type=WidgetType.TEXT,
    sort_priority=2,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_ONE_SHOT: True},
)

CONFIG_ITEM_AUTH_EMAIL_PASSWORD = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD,
    label="Email Account Password",
    default_value="",
    accept_blank=True,
    validator=_is_str,
    question="Password of the email account that sender uses",
    widget_type=WidgetType.PASSWORD,
    sort_priority=3,
    metadata={META_ALLOWED_PROFILES: [PROFILE_MALCOLM], META_ONE_SHOT: True, META_CONFIRM_ENTRY: True},
)

# Regenerating ------------------------------------------------------------------------------------
#   Requests for this run only, to replace what the auth provisioning step generated when it was
#   missing. They're never saved or exported; a settings file can ask with a "regenerate" list.


def _auth_paths(malcolm_config) -> AuthPaths:
    config_dir = getattr(malcolm_config, "config_dir_loaded", None) or get_default_config_dir()
    return AuthPaths(malcolm_path=get_malcolm_dir(), config_dir=config_dir)


def _confirm_replacing_internal_passwords(kind, what):
    def confirm(malcolm_config):
        try:
            if not existing_internal_secrets(_auth_paths(malcolm_config), kind):
                return None
        except Exception:
            pass
        return (
            f"{what} are already set. Replacing them breaks access to a {kind} database that already"
            " has data in it (until it's wiped). Replace them anyway?"
        )

    return confirm


def _confirm_replacing_forwarder_certs(malcolm_config):
    paths = _auth_paths(malcolm_config)
    if not os.path.isfile(os.path.join(paths.logstash_certs_dir, "server.key")):
        return None
    return (
        "Replacing the log forwarder certificates also replaces their CA. Every Hedgehog sending logs"
        " to this Malcolm will need new client certificates. Replace them anyway?"
    )


CONFIG_ITEM_AUTH_REGENERATE = ConfigItem(
    key=KEY_CONFIG_ITEM_AUTH_REGENERATE,
    label="Regenerate Certificates or Passwords",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question=(
        "Replace certificates or internal passwords Malcolm generated, when this configuration is saved?"
        " (Only for this run; missing ones are always created.)"
    ),
    widget_type=WidgetType.CHECKBOX,
    sort_priority=90,
    metadata={META_ONE_SHOT: True},
)


def _regenerate_item(key, label, question, sort_priority, malcolm_only=True, confirm=None):
    metadata = {META_ONE_SHOT: True}
    if malcolm_only:
        metadata[META_ALLOWED_PROFILES] = [PROFILE_MALCOLM]
    if confirm:
        metadata[META_CONFIRM_ENABLE] = confirm
    return ConfigItem(
        key=key,
        label=label,
        default_value=False,
        validator=lambda x: isinstance(x, bool),
        question=question,
        widget_type=WidgetType.CHECKBOX,
        sort_priority=sort_priority,
        metadata=metadata,
    )


CONFIG_ITEM_AUTH_REGENERATE_WEBCERTS = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_WEBCERTS,
    "New HTTPS Certificate",
    "Replace the self-signed certificate Malcolm's web interface uses",
    1,
)
CONFIG_ITEM_AUTH_REGENERATE_FWCERTS = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_FWCERTS,
    "New Log Forwarder Certificates",
    "Replace the CA and certificates for logs forwarded to Malcolm (Hedgehogs then need new client certificates)",
    2,
    confirm=_confirm_replacing_forwarder_certs,
)
CONFIG_ITEM_AUTH_REGENERATE_LOCALOS = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_LOCALOS,
    "New Local OpenSearch Account",
    "Replace the internal account Malcolm's services use for its local OpenSearch",
    3,
)
CONFIG_ITEM_AUTH_REGENERATE_POSTGRES = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_POSTGRES,
    "New PostgreSQL Superuser Password",
    "Replace PostgreSQL's superuser password (an existing database keeps the old one until it's wiped)",
    4,
    confirm=_confirm_replacing_internal_passwords("postgres", "PostgreSQL's superuser password"),
)
CONFIG_ITEM_AUTH_REGENERATE_NETBOX = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_NETBOX,
    "New NetBox Internal Passwords",
    "Replace NetBox's database password, secret key, and superuser password and API token",
    5,
    confirm=_confirm_replacing_internal_passwords("netbox", "NetBox's internal passwords"),
)
CONFIG_ITEM_AUTH_REGENERATE_KEYCLOAKDB = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_KEYCLOAKDB,
    "New Keycloak Database Password",
    "Replace the embedded Keycloak's database password",
    6,
    confirm=_confirm_replacing_internal_passwords("keycloakdb", "The embedded Keycloak's database password"),
)
CONFIG_ITEM_AUTH_REGENERATE_VALKEY = _regenerate_item(
    KEY_CONFIG_ITEM_AUTH_REGENERATE_VALKEY,
    "New Valkey Password",
    "Replace the password Malcolm's services use for Valkey",
    7,
    malcolm_only=False,
)


def get_auth_config_item_dict():
    """Get all ConfigItem objects from this module.

    Returns:
        Dict mapping configuration key strings to their ConfigItem objects
    """
    config_items = {}
    for key_name, key_value in globals().items():
        if isinstance(key_value, ConfigItem):
            config_items[key_value.key] = key_value
    return config_items


# A dictionary mapping configuration keys to their ConfigItem objects, created once at module load.
ALL_AUTH_CONFIG_ITEMS_DICT = get_auth_config_item_dict()

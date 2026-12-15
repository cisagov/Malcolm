#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Which part of a configuration a settings file export or import covers.

ALL is everything. AUTH is authentication: the Authentication tab's settings, the credentials
Malcolm uses to reach other services, the .env variables those map to, the generated secrets in
the secret .env files, and (in an encrypted export) the identity files. CONFIG is everything else.
"""

import re

from enum import Enum
from typing import Optional, Set

from scripts.malcolm_utils import is_secret_env_file


class SettingsScope(Enum):
    ALL = "all"
    AUTH = "auth"
    CONFIG = "config"

    @classmethod
    def parse(cls, value: Optional[str]) -> "SettingsScope":
        return cls(str(value).lower()) if value else cls.ALL

    @property
    def includes_auth(self) -> bool:
        return self in (SettingsScope.ALL, SettingsScope.AUTH)

    @property
    def includes_config(self) -> bool:
        return self in (SettingsScope.ALL, SettingsScope.CONFIG)


def auth_item_keys() -> Set[str]:
    """Settings that belong to the AUTH scope."""
    from scripts.installer.configs.configuration_items.auth import ALL_AUTH_CONFIG_ITEMS_DICT
    from scripts.installer.configs.constants.configuration_item_keys import (
        KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
        KEY_CONFIG_ITEM_NETBOX_TOKEN,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME,
    )

    return set(ALL_AUTH_CONFIG_ITEMS_DICT) | {
        KEY_CONFIG_ITEM_NETBOX_TOKEN,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
        # whether a remote OpenSearch account's connection verifies the server's certificate goes into
        #   its .curlrc file with the account (and the old auth_setup asked for it with the account)
        KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_SSL_VERIFY,
        KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_SSL_VERIFY,
        # whether a Hedgehog forwards its logs decides whether it has an account on a Malcolm at
        #   all, and auth provisioning acts on it, so it's configured and carried with authentication
        KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
    }


def item_in_scope(key: str, scope: SettingsScope) -> bool:
    if scope == SettingsScope.ALL:
        return True
    return (key in auth_item_keys()) == (scope == SettingsScope.AUTH)


def env_var_is_auth(file_name: str, variable: str, env_mapper) -> bool:
    """A .env variable mapped to settings belongs to their scope (auth if any of them is); an
    unmapped one is auth if it's in a secret .env file (generated passwords and the like)."""
    env_var = None
    for candidate in env_mapper.env_vars_by_file.get(file_name, []):
        if candidate.variable_name == variable:
            env_var = candidate
            break
    if env_var is not None and env_var.config_items:
        auth_keys = auth_item_keys()
        return any(key in auth_keys for key in env_var.config_items)
    return is_secret_env_file(file_name)


_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")


def filter_env_text(text: str, file_name: str, scope: SettingsScope, env_mapper) -> Optional[str]:
    """A .env file's text with only the variables in scope (comments and blank lines kept).
    Returns None when no variable in the file is in scope."""
    if scope == SettingsScope.ALL:
        return text
    want_auth = scope == SettingsScope.AUTH
    kept, any_kept = [], False
    for line in text.splitlines(keepends=True):
        match = _ASSIGNMENT.match(line)
        if not match:
            kept.append(line)
        elif env_var_is_auth(file_name, match.group(1), env_mapper) == want_auth:
            kept.append(line)
            any_kept = True
    return "".join(kept) if any_kept else None

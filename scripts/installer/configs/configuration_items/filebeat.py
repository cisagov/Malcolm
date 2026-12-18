#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Filebeat configuration items for Malcolm installer.

This module contains all configuration items related to Filebeat settings, including TCP listener options.
"""

from scripts.malcolm_constants import PROFILE_HEDGEHOG, WidgetType
from scripts.installer.core.config_item import ConfigItem

from scripts.installer.configs.constants.enums import FilebeatLogFormat
from scripts.installer.configs.constants.profile_scope_keys import META_ALLOWED_PROFILES
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_EXPOSE_FILEBEAT_TCP,
    KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_LOG_FORMAT,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_DEFAULTS,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_DROP_FIELD,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_SOURCE_FIELD,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_TARGET_FIELD,
    KEY_CONFIG_ITEM_FILEBEAT_TCP_TAG,
)

# Whether a Hedgehog sends the logs it generates to a Malcolm aggregator. Turning it off makes a
#   standalone sensor: it captures and stores artifacts locally and connects to no Malcolm at all,
#   so the connection to Malcolm's OpenSearch goes away with it and auth provisioning writes the
#   placeholder certificates and credentials Malcolm's startup checks still look for. It's on the
#   Authentication tab because what it decides is whether this sensor has an account on a Malcolm,
#   and it travels with the authentication scope (install.py --auth, --settings-scope auth).
CONFIG_ITEM_FILEBEAT_MAIN_LOGS = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_MAIN_LOGS,
    label="Forward Network Logs to Malcolm",
    default_value=True,
    validator=lambda x: isinstance(x, bool),
    question=(
        "Send the logs this sensor generates to a Malcolm aggregator? Answer no for a standalone"
        " sensor that captures and stores artifacts locally and forwards nothing"
    ),
    widget_type=WidgetType.CHECKBOX,
    sort_priority=1,
    metadata={META_ALLOWED_PROFILES: [PROFILE_HEDGEHOG]},
)

CONFIG_ITEM_EXPOSE_FILEBEAT_TCP = ConfigItem(
    key=KEY_CONFIG_ITEM_EXPOSE_FILEBEAT_TCP,
    label="Expose Filebeat TCP Listener",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question="Expose Filebeat TCP service for log ingestion?",
    widget_type=WidgetType.CHECKBOX,
)

CONFIG_ITEM_FILEBEAT_TCP_DEFAULTS = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_DEFAULTS,
    label="Use Filebeat TCP Listener Defaults",
    default_value=True,
    validator=lambda x: isinstance(x, bool),
    question="Use default field values for Filebeat TCP listener?",
    widget_type=WidgetType.CHECKBOX,
)

# Filebeat TCP log format
CONFIG_ITEM_FILEBEAT_TCP_LOG_FORMAT = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_LOG_FORMAT,
    label="Filebeat TCP Log Format",
    default_value="json",
    choices=[x.value for x in FilebeatLogFormat],
    validator=lambda x: isinstance(x, str) and x in [v.value for v in FilebeatLogFormat],
    question="Select log format for messages sent to Filebeat TCP listener",
    widget_type=WidgetType.SELECT,
)

# Default value handled in MalcolmConfig based on FILEBEAT_TCP_LOG_FORMAT
CONFIG_ITEM_FILEBEAT_TCP_PARSE_SOURCE_FIELD = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_SOURCE_FIELD,
    label="Filebeat TCP Source Field",
    default_value=None,
    validator=lambda x: isinstance(x, str),
    question="Source field name to parse for events sent to the Filebeat TCP input listener",
    widget_type=WidgetType.TEXT,
)

# Default value handled in MalcolmConfig based on FILEBEAT_TCP_LOG_FORMAT
CONFIG_ITEM_FILEBEAT_TCP_PARSE_TARGET_FIELD = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_TARGET_FIELD,
    label="Filebeat TCP Target Field",
    default_value=None,
    validator=lambda x: isinstance(x, str),
    question="Target field name to store decoded JSON fields for events sent to the Filebeat TCP input listener",
    widget_type=WidgetType.TEXT,
)

# Default value handled in MalcolmConfig based on FILEBEAT_TCP_LOG_FORMAT
CONFIG_ITEM_FILEBEAT_TCP_PARSE_DROP_FIELD = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_PARSE_DROP_FIELD,
    label="Filebeat TCP Drop Field",
    default_value=None,
    validator=lambda x: isinstance(x, str),
    question="Field to drop in events sent to the Filebeat TCP input listener",
    widget_type=WidgetType.TEXT,
)

CONFIG_ITEM_FILEBEAT_TCP_TAG = ConfigItem(
    key=KEY_CONFIG_ITEM_FILEBEAT_TCP_TAG,
    label="Filebeat TCP Tag",
    default_value="_malcolm_beats",
    validator=lambda x: isinstance(x, str),
    question="Tag to append to events sent to the Filebeat TCP input listener",
    widget_type=WidgetType.TEXT,
)


def get_filebeat_config_item_dict():
    """Get all ConfigItem objects from this module.
    Returns:
        Dict mapping configuration key strings to their ConfigItem objects
    """
    config_items = {}
    for key_name, key_value in globals().items():
        if isinstance(key_value, ConfigItem):
            config_items[key_value.key] = key_value
    return config_items


ALL_FILEBEAT_CONFIG_ITEMS_DICT = get_filebeat_config_item_dict()

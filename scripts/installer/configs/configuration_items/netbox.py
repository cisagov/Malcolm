#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.


"""NetBox configuration items for Malcolm installer.

This module contains all configuration items related to NetBox settings,
including NetBox instance management and network traffic enrichment options.
"""

from scripts.installer.core.config_item import ConfigItem, WordListConfigItem
from scripts.installer.configs.constants.enums import NetboxMode
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_NETBOX_AUTO_POPULATE,
    KEY_CONFIG_ITEM_NETBOX_LOGSTASH_AUTO_CREATE_PREFIX,
    KEY_CONFIG_ITEM_NETBOX_AUTO_POPULATE_SUBNET_FILTER,
    KEY_CONFIG_ITEM_NETBOX_LOGSTASH_ENRICH,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_NETBOX_SITE_NAME,
    KEY_CONFIG_ITEM_NETBOX_SSL_VERIFY,
    KEY_CONFIG_ITEM_NETBOX_TOKEN,
    KEY_CONFIG_ITEM_NETBOX_URL,
    KEY_CONFIG_ITEM_LOGSTASH_NETBOX_ENRICHED_LOG_TYPES,
)
from scripts.installer.configs.constants.profile_scope_keys import (
    META_ALLOWED_PROFILES,
    META_CHOICE_ALLOWED_PROFILES,
)
from scripts.malcolm_common import ValidNetBoxSubnetFilter
from scripts.malcolm_auth import valid_netbox_token
from scripts.malcolm_constants import WidgetType, PROFILE_MALCOLM, MALCOLM_ENRICHABLE_LOG_TYPES

CONFIG_ITEM_NETBOX_MODE = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_MODE,
    label="NetBox Mode",
    default_value="disabled",
    choices=[x.value for x in NetboxMode],
    validator=lambda x: isinstance(x, str) and x in [v.value for v in NetboxMode],
    question="Select NetBox mode",
    widget_type=WidgetType.SELECT,
    metadata={
        META_CHOICE_ALLOWED_PROFILES: {
            NetboxMode.LOCAL.value: [PROFILE_MALCOLM],
        },
    },
)

CONFIG_ITEM_NETBOX_URL = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_URL,
    label="NetBox URL",
    default_value="",
    validator=lambda x: isinstance(x, str),
    question='Remote NetBox URL',
    widget_type=WidgetType.TEXT,
)

CONFIG_ITEM_NETBOX_TOKEN = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_TOKEN,
    label="NetBox Token",
    default_value="",
    validator=lambda x: isinstance(x, str) and ((not x) or valid_netbox_token(x)),
    question="API token for the remote NetBox instance (40 hexadecimal characters)",
    widget_type=WidgetType.PASSWORD,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
    },
)

CONFIG_ITEM_NETBOX_SSL_VERIFY = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_SSL_VERIFY,
    label="Verify SSL for Remote NetBox",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question="Require SSL certificate validation for communication with remote NetBox instance?",
    widget_type=WidgetType.CHECKBOX,
)

CONFIG_ITEM_NETBOX_LOGSTASH_ENRICH = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_LOGSTASH_ENRICH,
    label="NetBox Enrichment",
    default_value=True,
    validator=lambda x: isinstance(x, bool),
    question="Enrich network traffic using NetBox?",
    widget_type=WidgetType.CHECKBOX,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
    },
)

CONFIG_ITEM_NETBOX_AUTO_POPULATE = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_AUTO_POPULATE,
    label="Auto-Populate NetBox Inventory",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question="Automatically populate NetBox inventory based on observed network traffic?",
    widget_type=WidgetType.CHECKBOX,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
    },
)

CONFIG_ITEM_NETBOX_LOGSTASH_AUTO_CREATE_PREFIX = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_LOGSTASH_AUTO_CREATE_PREFIX,
    label="Auto-Create Subnet Prefixes",
    default_value=False,
    validator=lambda x: isinstance(x, bool),
    question="Automatically create missing NetBox subnet prefixes based on observed network traffic?",
    widget_type=WidgetType.CHECKBOX,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
    },
)

CONFIG_ITEM_NETBOX_AUTO_POPULATE_SUBNET_FILTER = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_AUTO_POPULATE_SUBNET_FILTER,
    label="NetBox IP Autopopulation Filter",
    default_value="",
    validator=lambda x: isinstance(x, str) and ValidNetBoxSubnetFilter(x),
    question='CIDR subnets for NetBox IP autopopulation (e.g., 192.168.0.0/16,10.0.0.0/8 or site:192.168.0.0/16)',
    widget_type=WidgetType.TEXT,
    metadata={
        META_ALLOWED_PROFILES: [PROFILE_MALCOLM],
    },
    accept_blank=True,
)

# Default value handled in MalcolmConfig based on AUTO_POPULATE/AUTO_CREATE_PREFIX and PCAP_NODE_NAME
CONFIG_ITEM_NETBOX_SITE_NAME = ConfigItem(
    key=KEY_CONFIG_ITEM_NETBOX_SITE_NAME,
    label="NetBox Site Name",
    default_value=None,
    validator=lambda x: isinstance(x, str),
    question="Default NetBox site name",
    widget_type=WidgetType.TEXT,
)

CONFIG_ITEM_NETBOX_ENRICHED_LOG_TYPES = WordListConfigItem(
    key=KEY_CONFIG_ITEM_LOGSTASH_NETBOX_ENRICHED_LOG_TYPES,
    label="NetBox-Enriched Log Types",
    default_value=["default"],
    validator=lambda x: (isinstance(x, str) and (x in MALCOLM_ENRICHABLE_LOG_TYPES))
    or (
        isinstance(x, list)
        and all(isinstance(dataset, str) and (dataset in MALCOLM_ENRICHABLE_LOG_TYPES) for dataset in x)
    ),
    question='Log types to enrich via NetBox, separated by commas or spaces ("default", "all", "ics"/"ot" for ICS-tagged logs, provider.dataset pairs, or combinations)',
    widget_type=WidgetType.TEXT,
    accept_blank=True,
)


def get_netbox_config_item_dict():
    """Get all ConfigItem objects from this module.

    Returns:
        Dict mapping configuration key strings to their ConfigItem objects
    """
    config_items = {}
    # Iterate over globals to find all defined ConfigItem objects in this module
    for key_name, key_value in globals().items():
        # Check if this is a ConfigItem object
        if isinstance(key_value, ConfigItem):
            # Store the entire ConfigItem object with its key as the dictionary key
            config_items[key_value.key] = key_value
    return config_items


# A dictionary mapping configuration keys to their ConfigItem objects, created once at module load.
ALL_NETBOX_CONFIG_ITEMS_DICT = get_netbox_config_item_dict()

if __name__ == "__main__":
    # print(globals().items())
    print(ALL_NETBOX_CONFIG_ITEMS_DICT.keys())

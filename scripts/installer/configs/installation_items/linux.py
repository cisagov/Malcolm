#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.


"""
Linux-specific installation configuration items for Malcolm installer.

This module contains all configuration items related to the installation process
that are specific to Linux platforms, including Docker installation methods
and Linux-specific system configuration options.
"""

from scripts.installer.core.config_item import ConfigItem, WordListConfigItem
from scripts.installer.configs.constants.installation_item_keys import (
    KEY_INSTALLATION_ITEM_DOCKER_COMPOSE_INSTALL_METHOD,
    KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS,
    KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD,
)
from scripts.installer.configs.constants.enums import (
    DOCKER_COMPOSE_INSTALL_METHOD_LABELS,
    DOCKER_INSTALL_METHOD_LABELS,
    DockerInstallMethod,
    DockerComposeInstallMethod,
)
from scripts.malcolm_constants import WidgetType
from scripts.malcolm_common import GetNonRootMalcolmUserNames

# The one Docker installation setting on Linux. It replaced three that overlapped it (and the
#   installer only ever read those three): installDockerIfMissing, tryDockerRepository and
#   tryDockerConvenienceScript, still read from older settings files.
CONFIG_ITEM_DOCKER_INSTALL_METHOD = ConfigItem(
    key=KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD,
    label="Docker Installation Method",
    default_value=DockerInstallMethod.REPOSITORY,
    choices=[(x.value, DOCKER_INSTALL_METHOD_LABELS[x]) for x in DockerInstallMethod],
    validator=lambda x: x in DockerInstallMethod,
    question=(
        "How to install Docker if it isn't installed: from Docker's package repository, with Docker's "
        "convenience script (https://github.com/docker/docker-install), the repository with the script "
        "as a fallback, or not at all"
    ),
    widget_type=WidgetType.SELECT,
    metadata={
        "visible_when_runtime": "docker",
    },
)

# Only used when Docker Compose is still missing after Docker is installed (installing Docker
#   from its repository or with its convenience script normally includes the Compose plugin), so
#   it's labeled as a fallback; it's hidden when Compose is already available.
CONFIG_ITEM_DOCKER_COMPOSE_INSTALL_METHOD = ConfigItem(
    key=KEY_INSTALLATION_ITEM_DOCKER_COMPOSE_INSTALL_METHOD,
    label="Fallback Docker Compose Installation Method",
    default_value=DockerComposeInstallMethod.GITHUB,
    choices=[(x.value, DOCKER_COMPOSE_INSTALL_METHOD_LABELS[x]) for x in DockerComposeInstallMethod],
    validator=lambda x: x in DockerComposeInstallMethod,
    question=(
        "If Docker Compose still isn't available after Docker is installed (installing Docker normally "
        "includes it), whether to download it from Docker Compose's GitHub releases"
    ),
    widget_type=WidgetType.SELECT,
    metadata={
        "visible_when_runtime": "docker",
    },
)

# Docker installation questions (exactly matching original installer prompts)
CONFIG_ITEM_DOCKER_EXTRA_USERS = WordListConfigItem(
    key=KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS,
    label='Docker Users',
    default_value=GetNonRootMalcolmUserNames(),
    accept_blank=True,
    validator=lambda x: isinstance(x, list) and all(isinstance(user, str) for user in x),
    widget_type=WidgetType.TEXT,
    question="Add non-root users to the 'docker' group during installation (separated by commas or spaces, blank for none)",
    metadata={
        "visible_when_runtime": "docker",
    },
)


def get_linux_installation_config_item_dict():
    """Get all Linux-specific installation ConfigItem objects from this module.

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

    # Include shared installation items
    from scripts.installer.configs.installation_items.shared import (
        ALL_SHARED_INSTALLATION_CONFIG_ITEMS_DICT,
    )

    config_items.update(ALL_SHARED_INSTALLATION_CONFIG_ITEMS_DICT)

    return config_items


# A dictionary mapping configuration keys to their ConfigItem objects, created once at module load.
ALL_LINUX_INSTALLATION_CONFIG_ITEMS_DICT = get_linux_installation_config_item_dict()

if __name__ == "__main__":
    print("Linux installation config items:")
    print(list(ALL_LINUX_INSTALLATION_CONFIG_ITEMS_DICT.keys()))

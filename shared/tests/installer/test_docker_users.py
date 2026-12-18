#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Docker Users takes names separated by commas, spaces or both, and the installation uses
whatever any UI or settings file set."""

import pytest

from scripts.installer.configs.constants.installation_item_keys import KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS
from scripts.installer.core.config_item import WordListConfigItem
from scripts.installer.core.install_context import InstallContext


@pytest.mark.parametrize(
    "typed, expected",
    [
        ("vagrant", ["vagrant"]),
        ("vagrant analyst", ["vagrant", "analyst"]),
        ("vagrant,analyst", ["vagrant", "analyst"]),
        ("vagrant, analyst  seth", ["vagrant", "analyst", "seth"]),
        (["vagrant analyst"], ["vagrant", "analyst"]),  # what the TUI/DUI hand over for "vagrant analyst"
        ("", []),
        (" , ", []),
    ],
)
def test_word_list_parsing(typed, expected):
    item = WordListConfigItem(key="x", label="x", default_value=[], accept_blank=True)
    assert item.set_value(typed)[0]
    assert item.get_value() == expected


def _linux():
    context = InstallContext()
    context.initialize_for_platform("linux")
    return context


def test_the_installation_uses_the_items_value():
    context = _linux()
    context.set_item_value(KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS, "vagrant analyst")
    assert context.docker_extra_users == ["vagrant", "analyst"]
    context.set_item_value(KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS, "")
    assert context.docker_extra_users == []


def test_set_docker_extra_users_updates_the_item_too():
    context = _linux()
    context.set_docker_extra_users(["seth analyst"])
    assert context.get_value(KEY_INSTALLATION_ITEM_DOCKER_EXTRA_USERS) == ["seth", "analyst"]
    assert context.docker_extra_users == ["seth", "analyst"]


SPACE_FREE_LISTS = {
    "pcapIface": ("eth0 eth1", ["eth0", "eth1"]),
    "suricataDisableSids": ("2100498 2013028", ["2100498", "2013028"]),
    "pipelineScanners": ("ScanZip ScanPe", ["ScanZip", "ScanPe"]),
    "logstashNetBoxEnrichedDatasets": ("default ics", ["default", "ics"]),
    "reachbackRequestAcl": ("10.0.0.1 10.0.0.2", ["10.0.0.1", "10.0.0.2"]),
}


@pytest.mark.parametrize("key", sorted(SPACE_FREE_LISTS))
def test_space_free_lists_take_spaces_as_separators(key):
    from scripts.installer.core.malcolm_config import MalcolmConfig

    cfg = MalcolmConfig()
    typed, expected = SPACE_FREE_LISTS[key]
    assert isinstance(cfg.get_item(key), WordListConfigItem)
    cfg.set_value(key, typed)
    assert cfg.get_value(key) == expected
    cfg.set_value(key, ", ".join(expected))  # commas still work
    assert cfg.get_value(key) == expected


def test_extra_tags_keep_their_spaces():
    from scripts.installer.core.malcolm_config import MalcolmConfig

    cfg = MalcolmConfig()
    assert not isinstance(cfg.get_item("extraTags"), WordListConfigItem)
    cfg.set_value("extraTags", "building 3, site a")
    assert cfg.get_value("extraTags") == ["building 3", "site a"]

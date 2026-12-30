#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The DUI's menus list a section that starts applying after the menu was built (switching the run
profile, turning on live capture), as a freshly built menu would."""

import pytest

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.dui.dialog_configuration_menu import DialogConfigurationMenu


def _levels(menu):
    """{parent: [keys listed]} for every level reachable from the top."""
    seen, out, todo = set(), {}, [None]
    while todo:
        parent = todo.pop(0)
        if parent in seen:
            continue
        seen.add(parent)
        keys = menu._ordered_visible_children(parent)
        out[parent] = keys
        _choices, tag_map = menu._make_choice_list(keys, parent is None, parent)
        todo.extend(mapped.split(":", 1)[1] for mapped in tag_map.values() if mapped.startswith("GROUP:"))
    return out


def _menu(cfg):
    return DialogConfigurationMenu(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS)


@pytest.mark.parametrize(
    "setup, change, appears",
    [
        ({"malcolmProfile": "hedgehog"}, ("malcolmProfile", "malcolm"), ("menuRuntimeSettings", "menuRuntimeResources")),
        ({"malcolmProfile": "hedgehog"}, ("captureLiveNetworkTraffic", True), ("menuAnalysis", "menuAnalysisZeek")),
        ({"opensearchPrimaryMode": "opensearch-remote"}, ("opensearchPrimaryMode", "opensearch-local"),
         ("menuAuthentication", "menuAuthenticationEmail")),
    ],
)
def test_section_appears_after_a_change(setup, change, appears):
    cfg = MalcolmConfig()
    for key, value in setup.items():
        cfg.set_value(key, value)
    menu = _menu(cfg)
    parent, section = appears
    assert section not in menu._ordered_visible_children(parent)

    cfg.set_value(*change)

    assert section in menu._ordered_visible_children(parent)
    assert _levels(menu) == _levels(_menu(cfg))

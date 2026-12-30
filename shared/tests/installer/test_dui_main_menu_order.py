#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The DUI's main menu lists its sections in the order the TUI and GUI do (MAIN_MENU_ITEM_KEYS)."""

import pytest

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.dui.dialog_configuration_menu import DialogConfigurationMenu


@pytest.mark.parametrize("profile", ["malcolm", "hedgehog"])
def test_main_menu_order(profile):
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", profile)
    menu = DialogConfigurationMenu(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS)

    listed = menu._ordered_visible_children(None)

    assert listed == [key for key in MAIN_MENU_ITEM_KEYS if key in listed]
    assert listed[0] == "malcolmProfile"

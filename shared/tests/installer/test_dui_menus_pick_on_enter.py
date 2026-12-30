#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Every list the DUI shows (its menus, search results, value choices and installation options) is
a dialog menu: Enter picks the highlighted entry, no Space needed."""

import pytest

import scripts.installer.ui.dui.dialog_configuration_menu as config_menu
import scripts.installer.ui.dui.dialog_installation_menu as installation_menu
import scripts.installer.ui.shared.prompt_utils as prompt_utils
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_common import UserInterfaceMode

DUI = UserInterfaceMode.InteractionDialog


def _recorder(answer):
    calls = []

    def choose(prompt, choices=(), **kwargs):
        calls.append(kwargs)
        return answer(choices) if callable(answer) else answer

    return calls, choose


def test_configuration_menu(monkeypatch):
    calls, choose = _recorder("Save and Continue")
    monkeypatch.setattr(config_menu, "InstallerChooseOne", choose)
    menu = config_menu.DialogConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, ui_mode=DUI)
    assert menu.run() is True
    assert calls and all(kwargs.get("selectOnEnter") for kwargs in calls)


def test_search_results(monkeypatch):
    from scripts.malcolm_common import DialogBackException

    calls = []
    monkeypatch.setattr(config_menu, "InstallerAskForString", lambda *a, **k: "password")

    def back(prompt, choices=(), **kwargs):  # look at the results, then go back
        calls.append(kwargs)
        raise DialogBackException(prompt)

    monkeypatch.setattr(config_menu, "InstallerChooseOne", back)
    menu = config_menu.DialogConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, ui_mode=DUI)
    menu._handle_search()
    assert calls and calls[0].get("selectOnEnter")


def test_value_choices(monkeypatch):
    calls, choose = _recorder("hedgehog")
    monkeypatch.setattr(prompt_utils, "InstallerChooseOne", choose)
    cfg = MalcolmConfig()
    assert prompt_utils.prompt_config_item_value(ui_mode=DUI, config_item=cfg.get_item("malcolmProfile"), malcolm_config=cfg) == "hedgehog"
    assert calls[0].get("selectOnEnter")


def test_installation_menu(monkeypatch):
    calls, choose = _recorder("Save and Continue")
    monkeypatch.setattr(installation_menu, "InstallerChooseOne", choose)
    menu = installation_menu.DialogInstallationMenu.__new__(installation_menu.DialogInstallationMenu)
    ctx = InstallContext()
    menu.ctx, menu.ui_mode, menu.mc = ctx, DUI, MalcolmConfig()
    menu.child_map = installation_menu.build_child_map(ctx.items.items())
    menu.platform = None
    assert menu._navigate(None) is True
    assert calls and calls[0].get("selectOnEnter")

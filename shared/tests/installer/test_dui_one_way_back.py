#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The DUI offers one way back from each screen: its cancel button, labeled Back (or Exit at the top
level), instead of a separate Back button that did the same thing as Cancel."""

import pytest

import scripts.installer.ui.dui.dialog_configuration_menu as config_menu
import scripts.installer.ui.dui.dialog_installation_menu as installation_menu
import scripts.installer.ui.shared.prompt_utils as prompt_utils
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_common import DialogBackException, UserInterfaceMode

DUI = UserInterfaceMode.InteractionDialog


def test_menus(monkeypatch):
    calls = []
    answers = ["Analysis Settings", "Save and Continue"]

    def choose(prompt, choices=(), **kwargs):
        calls.append(kwargs)
        if len(calls) == 2:  # the submenu: leave it
            raise DialogBackException(prompt)
        return answers.pop(0)

    monkeypatch.setattr(config_menu, "InstallerChooseOne", choose)
    menu = config_menu.DialogConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, ui_mode=DUI)
    assert menu.run() is True
    top, submenu = calls[0], calls[1]
    assert top.get("cancelLabel") == "Exit" and not top.get("extraLabel")
    assert submenu.get("cancelLabel") == "Back" and not submenu.get("extraLabel")


def test_search(monkeypatch):
    seen = {}

    def ask(prompt, **kwargs):
        seen["term"] = kwargs
        return "password"

    def choose(prompt, choices=(), **kwargs):
        seen["results"] = kwargs
        raise DialogBackException(prompt)

    monkeypatch.setattr(config_menu, "InstallerAskForString", ask)
    monkeypatch.setattr(config_menu, "InstallerChooseOne", choose)
    config_menu.DialogConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, ui_mode=DUI)._handle_search()
    assert seen["term"].get("cancelLabel") == "Back"
    assert seen["results"].get("cancelLabel") == "Back" and not seen["results"].get("extraLabel")


@pytest.mark.parametrize(
    "key, patched, answer",
    [
        ("malcolmProfile", "InstallerChooseOne", "hedgehog"),
        ("pcapNodeName", "InstallerAskForString", "sensor"),
        ("authEmailPassword", "InstallerAskForPassword", ""),
    ],
)
def test_value_prompts(monkeypatch, key, patched, answer):
    seen = []
    monkeypatch.setattr(prompt_utils, patched, lambda *a, **kwargs: seen.append(kwargs) or answer)
    cfg = MalcolmConfig()
    prompt_utils.prompt_config_item_value(ui_mode=DUI, config_item=cfg.get_item(key), malcolm_config=cfg, back_label="Back")
    assert seen[0].get("cancelLabel") == "Back" and not seen[0].get("extraLabel")


def test_installation_menu(monkeypatch):
    calls = []
    monkeypatch.setattr(installation_menu, "InstallerChooseOne", lambda prompt, choices=(), **kwargs: calls.append(kwargs) or "Save and Continue")
    menu = installation_menu.DialogInstallationMenu.__new__(installation_menu.DialogInstallationMenu)
    ctx = InstallContext()
    menu.ctx, menu.ui_mode, menu.mc, menu.platform = ctx, DUI, MalcolmConfig(), None
    menu.child_map = installation_menu.build_child_map(ctx.items.items())
    assert menu._navigate(None) is True
    assert calls[0].get("cancelLabel") == "Exit" and not calls[0].get("extraLabel")

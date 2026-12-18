#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""In the DUI, Esc or Cancel in a submenu goes back a level (as Back does), and at the top it asks
before exiting without saving (No by default), rather than quitting and losing the changes."""

import pytest

import scripts.installer.ui.dui.dialog_configuration_menu as config_menu
import scripts.installer.ui.dui.dialog_installation_menu as installation_menu
import scripts.installer.ui.shared.prompt_utils as prompt_utils
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_common import DialogCanceledException, UserInterfaceMode

DUI = UserInterfaceMode.InteractionDialog
CANCEL = object()  # Esc or Cancel at that menu


def _script(module, monkeypatch, answers, confirm_answers=()):
    """Answer the menus in order (CANCEL raises as Esc does); record the exit question."""
    asked = []
    answers, confirm_answers = list(answers), list(confirm_answers)

    def choose(prompt, choices=(), **kwargs):
        answer = answers.pop(0)
        if answer is CANCEL:
            raise DialogCanceledException(prompt)
        return answer

    def yes_or_no(question, **kwargs):
        asked.append(question)
        return confirm_answers.pop(0)

    monkeypatch.setattr(module, "InstallerChooseOne", choose)
    monkeypatch.setattr(prompt_utils, "InstallerYesOrNo", yes_or_no)
    return asked, answers


def _config_menu():
    return config_menu.DialogConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, ui_mode=DUI)


def test_escape_in_a_submenu_goes_back(monkeypatch):
    asked, left = _script(config_menu, monkeypatch, ["Analysis Settings", CANCEL, "Save and Continue"])
    assert _config_menu().run() is True
    assert not asked and not left


@pytest.mark.parametrize("confirm, expected", [(False, True), (True, False)])
def test_escape_at_the_top_asks_first(monkeypatch, confirm, expected):
    asked, _left = _script(config_menu, monkeypatch, [CANCEL, "Save and Continue"], [confirm])
    assert _config_menu().run() is expected
    assert len(asked) == 1 and "without saving" in asked[0]


def test_installation_menu_too(monkeypatch):
    asked, _left = _script(installation_menu, monkeypatch, [CANCEL, "Save and Continue"], [False])
    menu = installation_menu.DialogInstallationMenu.__new__(installation_menu.DialogInstallationMenu)
    ctx = InstallContext()
    menu.ctx, menu.ui_mode, menu.mc, menu.platform = ctx, DUI, MalcolmConfig(), None
    menu.child_map = installation_menu.build_child_map(ctx.items.items())
    assert menu._navigate(None) is True
    assert len(asked) == 1


def test_escape_at_the_question_means_no(monkeypatch):
    def yes_or_no(question, **kwargs):
        raise DialogCanceledException(question)

    monkeypatch.setattr(prompt_utils, "InstallerYesOrNo", yes_or_no)
    assert prompt_utils.confirm_exit_without_saving(DUI) is False

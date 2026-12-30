#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Switching the run profile from the TUI or DUI asks first and then lists what the switch changed,
as the GUI does."""

import builtins

import pytest

import scripts.malcolm_common as malcolm_common
import scripts.installer.ui.tui.base_menu as base_menu
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.profile_switch import profile_switch_question, set_run_profile
from scripts.malcolm_common import UserInterfaceMode
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM

P = "malcolmProfile"


@pytest.fixture
def dialogs(monkeypatch):
    """Stand-ins for the yes/no and message prompts; set state["answer"]."""
    state = {"answer": True, "asked": [], "messages": []}

    def yes_or_no(question, *args, **kwargs):
        state["asked"].append(question)
        return state["answer"]

    import scripts.installer.ui.shared.prompt_utils as prompt_utils

    def display(message, *args, **kwargs):
        state["messages"].append(message)

    monkeypatch.setattr(malcolm_common, "InstallerYesOrNo", yes_or_no)
    monkeypatch.setattr(malcolm_common, "InstallerDisplayMessage", display)
    # show_message() uses prompt_utils' own names, and waits for Enter in the text interface
    monkeypatch.setattr(prompt_utils, "InstallerDisplayMessage", display)
    monkeypatch.setattr(prompt_utils, "InstallerAskForString", lambda *a, **k: state["asked"].append("(Enter)") or "")
    return state


def test_asks_then_reports(dialogs):
    cfg = MalcolmConfig()
    assert set_run_profile(cfg, PROFILE_HEDGEHOG, UserInterfaceMode.InteractionInput) is True

    assert dialogs["asked"][0] == profile_switch_question(PROFILE_MALCOLM, PROFILE_HEDGEHOG)
    assert cfg.get_value(P) == PROFILE_HEDGEHOG
    assert len(dialogs["messages"]) == 1
    report = dialogs["messages"][0]
    assert report.startswith("Switching to Hedgehog changed:")
    assert "NetBox Mode: local → disabled" in report
    assert "Primary Document Store: opensearch-local → opensearch-remote" in report


def test_declining_changes_nothing(dialogs):
    cfg = MalcolmConfig()
    before = {k: cfg.get_value(k) for k in cfg.get_all_config_items()}
    dialogs["answer"] = False

    assert set_run_profile(cfg, PROFILE_HEDGEHOG, UserInterfaceMode.InteractionInput) is False

    assert {k: cfg.get_value(k) for k in cfg.get_all_config_items()} == before
    assert not dialogs["messages"]


def test_same_profile_asks_nothing(dialogs):
    cfg = MalcolmConfig()
    assert set_run_profile(cfg, PROFILE_MALCOLM, UserInterfaceMode.InteractionInput) is True
    assert not dialogs["asked"] and not dialogs["messages"]


@pytest.mark.parametrize("confirm, expected", [("y", PROFILE_HEDGEHOG), ("n", PROFILE_MALCOLM), ("", PROFILE_MALCOLM)])
def test_tui_run_profile(monkeypatch, capsys, confirm, expected):
    monkeypatch.setattr(base_menu, "ClearScreen", lambda: None)
    # the real question, answered through input(), whatever another test may have patched
    monkeypatch.setattr(
        malcolm_common,
        "InstallerYesOrNo",
        lambda question, default=None, uiMode=None, **kwargs: malcolm_common.YesOrNo(
            question,
            default=default,
            defaultBehavior=malcolm_common.UserInputDefaultsBehavior.DefaultsPrompt
            | malcolm_common.UserInputDefaultsBehavior.DefaultsAccept,
            uiMode=uiMode,
        ),
    )
    answers = ["2", confirm]  # choose hedgehog, then answer the question (Enter: No)
    prompts = []
    monkeypatch.setattr(builtins, "input", lambda prompt="": prompts.append(prompt) or (answers.pop(0) if answers else ""))
    from scripts.installer.ui.tui.configuration_menu import ConfigurationMenu

    cfg = MalcolmConfig()
    menu = ConfigurationMenu(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS)
    menu.build_menu()
    menu.process_choice(str(menu.displayed_keys.index(P) + 1))

    assert cfg.get_value(P) == expected
    asked = "\n".join(prompts)
    assert "Switch the run profile from Malcolm to Hedgehog?" in asked
    out = capsys.readouterr().out
    assert ("Switching to Hedgehog changed:" in out) == (expected == PROFILE_HEDGEHOG)


def test_dui_run_profile(monkeypatch, dialogs):
    import scripts.installer.ui.dui.dialog_configuration_menu as dui_menu

    monkeypatch.setattr(dui_menu, "prompt_config_item_value", lambda **kwargs: PROFILE_HEDGEHOG)
    cfg = MalcolmConfig()
    menu = dui_menu.DialogConfigurationMenu.__new__(dui_menu.DialogConfigurationMenu)
    menu.mc, menu.ui_mode = cfg, UserInterfaceMode.InteractionDialog

    menu._prompt_for_item_value(P)

    assert cfg.get_value(P) == PROFILE_HEDGEHOG
    assert dialogs["asked"] and dialogs["messages"][0].startswith("Switching to Hedgehog changed:")

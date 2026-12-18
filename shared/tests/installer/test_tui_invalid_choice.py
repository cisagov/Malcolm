#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""An invalid choice at a TUI menu is reported once, with one "Press Enter to continue"."""

import builtins

import pytest

import scripts.installer.ui.tui.base_menu as base_menu
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.tui.configuration_menu import ConfigurationMenu


@pytest.fixture
def menu(monkeypatch):
    monkeypatch.setattr(base_menu, "ClearScreen", lambda: None)
    menu = ConfigurationMenu(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS)
    menu.build_menu()
    return menu


@pytest.mark.parametrize(
    "choice, message",
    [("99", "Invalid item number: 99"), ("0", "Invalid item number: 0"), ("-1", "Invalid item number: -1"),
     ("abc", "Invalid input: abc")],
)
def test_reported_once(menu, monkeypatch, capsys, choice, message):
    prompts = []
    monkeypatch.setattr(builtins, "input", lambda prompt="": prompts.append(prompt) or "")

    assert menu.process_choice(choice) is None

    printed = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert printed == [message]
    assert len(prompts) == 1


def test_a_valid_number_still_selects(menu, monkeypatch):
    monkeypatch.setattr(builtins, "input", lambda prompt="": "")
    analysis = menu.displayed_keys.index("menuAnalysis")
    assert not menu.malcolm_config.is_menu_item_expanded("menuAnalysis")

    menu.process_choice(str(analysis + 1))

    assert menu.malcolm_config.is_menu_item_expanded("menuAnalysis")

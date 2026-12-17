#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Messages the TUI shows on the way back to its menu wait for Enter: the menu clears the screen
when it's drawn again, which used to wipe them before they could be read."""

import builtins
import getpass

import pytest

import scripts.installer.ui.shared.prompt_utils as prompt_utils
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.prompt_utils import prompt_config_item_value, show_message
from scripts.malcolm_common import UserInterfaceMode

TUI = UserInterfaceMode.InteractionInput


@pytest.fixture
def typed(monkeypatch):
    """Scripted answers for input() and getpass(); records the input() prompts."""
    state = {"queue": [], "prompts": []}

    def answer(prompt=""):
        state["prompts"].append(str(prompt))
        return state["queue"].pop(0) if state["queue"] else ""

    monkeypatch.setattr(builtins, "input", answer)
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": state["queue"].pop(0))
    return state


def test_show_message_waits_in_the_tui(typed, capsys):
    show_message("Something to read", TUI)
    assert "Something to read" in capsys.readouterr().out
    assert len(typed["prompts"]) == 1 and "Press Enter" in typed["prompts"][0]


def test_show_message_doesnt_add_a_prompt_to_a_dialog(monkeypatch):
    shown, asked = [], []
    monkeypatch.setattr(prompt_utils, "InstallerDisplayMessage", lambda message, **k: shown.append(message))
    monkeypatch.setattr(prompt_utils, "InstallerAskForString", lambda *a, **k: asked.append(a))

    show_message("Something to read", UserInterfaceMode.InteractionDialog)

    assert shown == ["Something to read"] and not asked


def test_password_mismatch_waits(typed, capsys):
    cfg = MalcolmConfig()
    typed["queue"] = ["first-pass1", "second-pass"]  # the two getpass entries

    assert prompt_config_item_value(ui_mode=TUI, config_item=cfg.get_item("authAdminPassword"), malcolm_config=cfg) is None

    assert "didn't match" in capsys.readouterr().out
    assert any("Press Enter" in p for p in typed["prompts"])


def test_tui_warning_waits(typed, capsys):
    from scripts.installer.ui.tui.tui_installer_ui import TUIInstallerUI

    TUIInstallerUI().display_warning("Too little memory")

    assert "Too little memory" in capsys.readouterr().out
    assert any("Press Enter" in p for p in typed["prompts"])

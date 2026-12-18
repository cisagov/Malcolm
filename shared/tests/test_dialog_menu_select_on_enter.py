#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""ChooseOne(selectOnEnter=True) uses a dialog menu, where Enter picks the highlighted entry and the
cursor starts on the selected one; without it, a radiolist as before (Space marks, Enter confirms)."""

import os
import sys
from pathlib import Path

import pytest

# scripts.* needs the repository root on sys.path, which shared/tests/conftest.py doesn't add
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import scripts.malcolm_common as mc  # noqa: E402

CHOICES = [("malcolm", "", True), ("hedgehog", "", False)]


@pytest.fixture
def dialog(monkeypatch):
    if mc.Dialog is None:
        pytest.skip("pythondialog not installed")
    calls = []

    class _FakeDialog:
        def menu(self, text, **kwargs):
            calls.append(("menu", kwargs))
            return mc.Dialog.OK, "hedgehog"

        def radiolist(self, text, **kwargs):
            calls.append(("radiolist", kwargs))
            return mc.Dialog.OK, "malcolm"

    monkeypatch.setattr(mc, "MainDialog", _FakeDialog())
    monkeypatch.setattr(mc.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((100, 30)))
    return calls


def test_select_on_enter_uses_a_menu(dialog):
    reply = mc.ChooseOne("Run Profile", choices=CHOICES, uiMode=mc.UserInterfaceMode.InteractionDialog, selectOnEnter=True)

    widget, kwargs = dialog[0]
    assert widget == "menu"
    assert kwargs["choices"] == [("malcolm", ""), ("hedgehog", "")]  # a menu's rows have no selected flag
    assert kwargs["default_item"] == "malcolm"  # the cursor starts on the current value
    assert reply == "hedgehog"


def test_installer_wrapper_passes_it_on(dialog):
    mc.InstallerChooseOne("Run Profile", choices=CHOICES, uiMode=mc.UserInterfaceMode.InteractionDialog, selectOnEnter=True)
    assert dialog[0][0] == "menu"


def test_default_is_still_a_radiolist(dialog):
    assert mc.ChooseOne("Run Profile", choices=CHOICES, uiMode=mc.UserInterfaceMode.InteractionDialog) == "malcolm"
    assert dialog[0][0] == "radiolist"

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""ChooseOne, AskForString and AskForPassword (and their Installer wrappers) can relabel dialog's
cancel button (e.g., "Back" or "Exit") with cancelLabel; without it, dialog's own "Cancel" stays."""

import os
import sys
from pathlib import Path

import pytest

# scripts.* needs the repository root on sys.path, which shared/tests/conftest.py doesn't add
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import scripts.malcolm_common as mc  # noqa: E402

DIALOG = mc.UserInterfaceMode.InteractionDialog


@pytest.fixture
def dialog(monkeypatch):
    if mc.Dialog is None:
        pytest.skip("pythondialog not installed")
    calls = {}

    class _FakeDialog:
        def menu(self, text, **kwargs):
            calls["menu"] = kwargs
            return mc.Dialog.OK, "a"

        def radiolist(self, text, **kwargs):
            calls["radiolist"] = kwargs
            return mc.Dialog.OK, "a"

        def inputbox(self, text, **kwargs):
            calls["inputbox"] = kwargs
            return mc.Dialog.OK, "typed"

        def passwordbox(self, text, **kwargs):
            calls["passwordbox"] = kwargs
            return mc.Dialog.OK, "secret"

    monkeypatch.setattr(mc, "MainDialog", _FakeDialog())
    monkeypatch.setattr(mc.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((100, 30)))
    return calls


CHOICES = [("a", "", True), ("b", "", False)]


def test_relabeled(dialog):
    mc.InstallerChooseOne("Pick", choices=CHOICES, uiMode=DIALOG, selectOnEnter=True, cancelLabel="Back")
    mc.InstallerChooseOne("Pick", choices=CHOICES, uiMode=DIALOG, cancelLabel="Exit")
    mc.InstallerAskForString("Type", default="x", uiMode=DIALOG, cancelLabel="Back")
    mc.InstallerAskForPassword("Secret", uiMode=DIALOG, cancelLabel="Back")
    assert dialog["menu"]["cancel_label"] == "Back"
    assert dialog["radiolist"]["cancel_label"] == "Exit"
    assert dialog["inputbox"]["cancel_label"] == "Back"
    assert dialog["passwordbox"]["cancel_label"] == "Back"


def test_default_keeps_cancel(dialog):
    mc.ChooseOne("Pick", choices=CHOICES, uiMode=DIALOG)
    mc.AskForString("Type", default="x", uiMode=DIALOG)
    mc.AskForPassword("Secret", uiMode=DIALOG)
    for widget in ("radiolist", "inputbox", "passwordbox"):
        assert "cancel_label" not in dialog[widget]


def test_relabeled_cancel_still_cancels(dialog, monkeypatch):
    class _Cancelled:
        def inputbox(self, text, **kwargs):
            return mc.Dialog.CANCEL, ""

    monkeypatch.setattr(mc, "MainDialog", _Cancelled())
    with pytest.raises(mc.DialogCanceledException):
        mc.AskForString("Type", default="x", uiMode=DIALOG, cancelLabel="Back")

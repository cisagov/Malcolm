#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A dialog yes/no box is wide enough for its buttons (dialog makes each as wide as the longest
label, e.g., "Back to Settings"), within the terminal."""

import os
import sys
from pathlib import Path

import pytest

# scripts.* needs the repository root on sys.path, which shared/tests/conftest.py doesn't add
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import scripts.malcolm_common as mc  # noqa: E402


@pytest.fixture
def dialog(monkeypatch):
    if mc.Dialog is None:
        pytest.skip("pythondialog not installed")
    calls = []

    class _FakeDialog:
        def yesno(self, text, **kwargs):
            calls.append(kwargs)
            return mc.Dialog.OK

    monkeypatch.setattr(mc, "MainDialog", _FakeDialog())
    return calls


def _terminal(monkeypatch, columns):
    monkeypatch.setattr(mc.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((columns, 40)))


def test_buttons_fit(dialog, monkeypatch):
    _terminal(monkeypatch, 120)
    mc.YesOrNo("Proceed?", default=False, uiMode=mc.UserInterfaceMode.InteractionDialog, extraLabel="Back to Settings")
    labels = ["No", "Yes", "Back to Settings"]
    assert dialog[0]["width"] >= len(labels) * (max(len(label) for label in labels) + 4) + 4


def test_still_within_the_terminal(dialog, monkeypatch):
    _terminal(monkeypatch, 50)
    mc.YesOrNo("Proceed?", default=False, uiMode=mc.UserInterfaceMode.InteractionDialog, extraLabel="Back to Settings")
    assert dialog[0]["width"] <= 50 - mc._DIALOG_TERMINAL_WIDTH_MARGIN

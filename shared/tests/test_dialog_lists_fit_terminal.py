#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A dialog radiolist or checklist fits the terminal: its width is capped there, and an item
(description) too long to sit beside the longest tag is shortened with an ellipsis. Given a box wider
than the terminal, dialog squeezed the tag column and left old text behind. Tags are untouched."""

import os
import sys
from pathlib import Path

import pytest

# scripts.* needs the repository root on sys.path, which shared/tests/conftest.py doesn't add
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import scripts.malcolm_common as mc  # noqa: E402


class _FakeDialog:
    def __init__(self):
        self.calls = []

    def radiolist(self, text, **kwargs):
        self.calls.append(kwargs)
        return mc.Dialog.OK, kwargs["choices"][0][0]

    def checklist(self, text, **kwargs):
        self.calls.append(kwargs)
        return mc.Dialog.OK, [kwargs["choices"][0][0]]


@pytest.fixture
def dialog(monkeypatch):
    if mc.Dialog is None:
        pytest.skip("pythondialog not installed")
    fake = _FakeDialog()
    monkeypatch.setattr(mc, "MainDialog", fake)
    monkeypatch.setattr(mc.shutil, "get_terminal_size", lambda fallback=None: os.terminal_size((80, 24)))
    return fake


LONG = "not port 5044 and not port 5045 and not port 8005 and not port 8006 and not port 9200"
CHOICES = [
    ("Capture Filter", LONG, True),
    ("Capture Live Traffic with netsniff-ng", "Yes", False),
    ("Optimize Interface Settings for Capture", "Yes", False),
]


def test_radiolist_fits(dialog):
    reply = mc.ChooseOne("Pick one", choices=CHOICES, uiMode=mc.UserInterfaceMode.InteractionDialog)

    kwargs = dialog.calls[0]
    assert kwargs["width"] <= 80 - mc._DIALOG_TERMINAL_WIDTH_MARGIN
    tags = [c[0] for c in kwargs["choices"]]
    assert tags == [c[0] for c in CHOICES]  # tags are what dialog returns
    max_tag = max(len(t) for t in tags)
    for tag, item, _status in kwargs["choices"]:
        assert max_tag + len(item) + mc._DIALOG_MENU_ROW_OVERHEAD <= kwargs["width"]
    shortened = kwargs["choices"][0][1]
    assert shortened.endswith("…") and LONG.startswith(shortened[:-1])
    assert kwargs["choices"][1][1] == "Yes"
    assert reply == "Capture Filter"


def test_checklist_fits(dialog):
    mc.ChooseMultiple("Pick some", choices=CHOICES, uiMode=mc.UserInterfaceMode.InteractionDialog)
    kwargs = dialog.calls[0]
    assert kwargs["width"] <= 80 - mc._DIALOG_TERMINAL_WIDTH_MARGIN
    assert kwargs["choices"][0][1].endswith("…")


def test_short_rows_are_left_alone(dialog):
    short = [("One", "first", True), ("Two", "second", False)]
    mc.ChooseOne("Pick one", choices=short, uiMode=mc.UserInterfaceMode.InteractionDialog)
    assert dialog.calls[0]["choices"] == short

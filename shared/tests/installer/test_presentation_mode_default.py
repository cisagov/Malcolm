#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Without --gui/--dui/--tui, the installer uses the GUI if it can, else the DUI, else the TUI;
an explicit choice always wins."""

from types import SimpleNamespace

import pytest

import scripts.install as install
from scripts.malcolm_constants import PresentationMode


def _args(**flags):
    return SimpleNamespace(**{"non_interactive": False, "tui": False, "dui": False, "gui": False, **flags})


@pytest.fixture
def env(monkeypatch):
    """state["gui_libs"], state["display"], state["dialog"]: whether each is available."""
    state = {"gui_libs": True, "display": True, "dialog": True}
    monkeypatch.setattr(install, "gui_library_problem", lambda: None if state["gui_libs"] else "no customtkinter")
    monkeypatch.setattr(
        install, "gui_display_problem", lambda open_display=True: None if state["display"] else "no display"
    )
    monkeypatch.setattr(install, "python_dialog_available", lambda: state["dialog"])
    return state


@pytest.mark.parametrize(
    "gui_libs, display, dialog, expected",
    [
        (True, True, True, PresentationMode.MODE_GUI),
        (True, False, True, PresentationMode.MODE_DUI),  # e.g., over SSH, or sudo without DISPLAY
        (False, True, True, PresentationMode.MODE_DUI),
        (False, True, False, PresentationMode.MODE_TUI),
        (True, False, False, PresentationMode.MODE_TUI),
    ],
)
def test_default_order(env, gui_libs, display, dialog, expected):
    env.update(gui_libs=gui_libs, display=display, dialog=dialog)
    assert install.determine_presentation_mode(_args()) == expected


def test_explicit_choices_win(env):
    assert install.determine_presentation_mode(_args(tui=True)) == PresentationMode.MODE_TUI
    assert install.determine_presentation_mode(_args(dui=True)) == PresentationMode.MODE_DUI
    assert install.determine_presentation_mode(_args(non_interactive=True)) == PresentationMode.MODE_SILENT
    env["display"] = False  # an explicit --gui doesn't check the display first
    assert install.determine_presentation_mode(_args(gui=True)) == PresentationMode.MODE_GUI


def test_explicit_choices_that_cant_run_are_errors(env):
    env.update(gui_libs=False, dialog=False)
    with pytest.raises(RuntimeError, match="no customtkinter"):
        install.determine_presentation_mode(_args(gui=True))
    with pytest.raises(RuntimeError, match="python-dialog"):
        install.determine_presentation_mode(_args(dui=True))


def test_no_display_variable_on_linux(monkeypatch):
    monkeypatch.setattr(install.sys, "platform", "linux")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    assert "no display" in install.gui_display_problem(open_display=False)
    monkeypatch.setenv("DISPLAY", ":0")
    assert install.gui_display_problem(open_display=False) is None


def test_macos_ssh_session_without_a_display(monkeypatch):
    monkeypatch.setattr(install.sys, "platform", "darwin")
    monkeypatch.setenv("SSH_CONNECTION", "10.0.0.2 50000 10.0.0.3 22")
    monkeypatch.delenv("DISPLAY", raising=False)
    assert "SSH" in install.gui_display_problem(open_display=False)


@pytest.mark.parametrize(
    "mode, expected",
    [
        (PresentationMode.MODE_GUI, False),
        (PresentationMode.MODE_SILENT, False),
        (PresentationMode.MODE_TUI, True),
        (PresentationMode.MODE_DUI, True),
    ],
)
def test_terminal_splash_only_for_the_terminal_uis(mode, expected):
    args = SimpleNamespace(skipSplash=False, non_interactive=False)
    assert install.terminal_splash_wanted(args, mode, on_terminal=True) is expected


def test_terminal_splash_skipped_off_a_terminal_or_when_asked():
    args = SimpleNamespace(skipSplash=False, non_interactive=False)
    assert install.terminal_splash_wanted(args, PresentationMode.MODE_TUI, on_terminal=False) is False
    args.skipSplash = True
    assert install.terminal_splash_wanted(args, PresentationMode.MODE_TUI, on_terminal=True) is False

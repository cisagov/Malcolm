#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The GUI runs a long step (the installation) in the background, showing its log, while the
window stays responsive; questions the step asks are shown on the Tk thread."""

import time

import pytest

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.utils.logger_utils import InstallerLogger


def _descendants(widget):
    for child in widget.winfo_children():
        yield child
        yield from _descendants(child)


@pytest.fixture
def gui(root, monkeypatch):
    from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI
    from scripts.installer.ui.gui.main_window import MainWindow

    ui = GUIInstallerUI()
    monkeypatch.setattr(ui, "_root", root)
    ui._main_window = MainWindow(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    return ui


def _once_progress_shows(window, schedule):
    """Run schedule() right after the progress screen loads (loading it cancels pending after()
    callbacks, so clicks scheduled before then would never fire)."""
    original = window.load_progress_phase

    def load(*args, **kwargs):
        original(*args, **kwargs)
        schedule()

    window.load_progress_phase = load


def _click_when(root, condition, find_button, clicked, every_ms=50):
    def check():
        if condition():
            button = find_button()
            if button is not None:
                clicked.append(button.cget("text"))
                button.invoke()
                return
        root.after(every_ms, check)

    root.after(every_ms, check)


def test_task_runs_in_the_background_and_close_returns_its_result(root, gui):
    window = gui._main_window
    answered = []

    def task():
        InstallerLogger.info("installing docker")
        time.sleep(0.3)  # the window keeps handling events meanwhile
        answered.append(gui.ask_yes_no("Add users to the docker group?"))  # from the worker thread
        InstallerLogger.info("loading images")
        return True

    clicked = []

    def schedule():
        # answer the question dialog when it appears
        _click_when(
            root,
            lambda: any(isinstance(w, customtkinter.CTkToplevel) for w in root.winfo_children()),
            lambda: next(
                (w for t in root.winfo_children() if isinstance(t, customtkinter.CTkToplevel)
                 for w in _descendants(t) if isinstance(w, customtkinter.CTkButton) and w.cget("text") == "Yes"),
                None,
            ),
            clicked,
        )
        # click Close once it's enabled
        _click_when(
            root,
            lambda: window._save_button.cget("state") == "normal",
            lambda: window._save_button,
            clicked,
        )

    _once_progress_shows(window, schedule)

    assert gui.run_with_progress("Installing Malcolm", task) is True
    assert answered == [True]
    assert clicked == ["Yes", "Close"]
    log = window._progress_log.get("1.0", "end")
    assert "installing docker" in log and "loading images" in log


def test_a_failing_task_is_reported_and_its_error_raised(root, gui):
    window = gui._main_window

    def task():
        raise RuntimeError("apt-get failed")

    clicked = []
    _once_progress_shows(
        window,
        lambda: _click_when(
            root,
            lambda: window._save_button.cget("state") == "normal",
            lambda: window._save_button,
            clicked,
        ),
    )
    with pytest.raises(RuntimeError, match="apt-get failed"):
        gui.run_with_progress("Installing Malcolm", task)
    assert "apt-get failed" in window._progress_status.cget("text")


def test_finished_text_is_shown_when_the_task_succeeds(root, gui):
    window = gui._main_window
    clicked = []
    _once_progress_shows(
        window,
        lambda: _click_when(
            root,
            lambda: window._save_button.cget("state") == "normal",
            lambda: window._save_button,
            clicked,
        ),
    )
    assert gui.run_with_progress(
        "Installing Malcolm", lambda: True, finished_text=lambda: "Finished. Reboot this system before starting Malcolm."
    )
    assert window._progress_status.cget("text") == "Finished. Reboot this system before starting Malcolm."

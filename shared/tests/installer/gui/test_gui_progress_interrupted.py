#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A background task (the save, the installation) unwinds when the GUI ends while it's running.

Ctrl+C, a closed terminal or SIGTERM end the GUI with SystemExit on the main thread (see tk_root and
install.py). The task runs in a daemon thread, which used to just stop when the process exited, so
its cleanup never ran (e.g., removing the staging directory a certificate is made in). Now SystemExit
is raised in that thread too, and the GUI waits for it to unwind.
"""

import threading
import time

import pytest

from gui_requirements import require_gui

require_gui()

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS  # noqa: E402
from scripts.installer.core.install_context import InstallContext  # noqa: E402
from scripts.installer.core.malcolm_config import MalcolmConfig  # noqa: E402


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
    callbacks)."""
    original = window.load_progress_phase

    def load(*args, **kwargs):
        original(*args, **kwargs)
        schedule()

    window.load_progress_phase = load


def _end_gui(code):
    # what the signal handlers do on the main thread
    raise SystemExit(code)


def test_task_unwinds_when_the_gui_ends_during_it(root, gui):
    started, release = threading.Event(), threading.Event()
    task_thread, cleaned_up = [], []

    def task():
        task_thread.append(threading.current_thread())
        started.set()
        try:
            while not release.is_set():  # stands in for waiting on a child process (e.g., openssl)
                time.sleep(0.02)
            return True
        finally:
            cleaned_up.append(True)

    def schedule():
        def end_once_started():
            if not started.is_set():
                root.after(20, end_once_started)
                return
            _end_gui(143)

        root.after(20, end_once_started)

    _once_progress_shows(gui._main_window, schedule)
    try:
        with pytest.raises(SystemExit) as ended:
            gui.run_with_progress("Saving", task)
        assert ended.value.code == 143  # the main thread's own exit status is kept
        assert cleaned_up == [True]
        assert not task_thread[0].is_alive()
    finally:
        release.set()


def test_task_waiting_for_the_gui_unwinds_too(root, gui):
    # the task asked the GUI something (run on the Tk thread), and the GUI ended before running it
    task_thread, cleaned_up = [], []

    def task():
        task_thread.append(threading.current_thread())
        try:
            return gui._call_on_ui_thread(lambda: True)
        finally:
            cleaned_up.append(True)

    def schedule():
        def end_once_asked():
            # before the progress screen's own polling runs the queued call
            deadline = time.monotonic() + 10
            while gui._ui_calls.empty() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert not gui._ui_calls.empty()
            _end_gui(129)

        root.after(1, end_once_asked)

    _once_progress_shows(gui._main_window, schedule)
    with pytest.raises(SystemExit) as ended:
        gui.run_with_progress("Saving", task)
    assert ended.value.code == 129
    assert cleaned_up == [True]
    assert not task_thread[0].is_alive()

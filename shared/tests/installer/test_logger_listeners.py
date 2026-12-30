#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""InstallerLogger listeners (used by the GUI's installation log) and the terminal UIs'
run_with_progress, which just runs the task."""

from scripts.installer.utils.logger_utils import InstallerLogger


def test_listeners_get_every_message_until_removed():
    seen = []

    def listener(label, message):
        seen.append((label, message))

    InstallerLogger.add_listener(listener)
    try:
        InstallerLogger.info("installing docker")
        InstallerLogger.warning("low memory")
    finally:
        InstallerLogger.remove_listener(listener)
    InstallerLogger.info("not seen")
    assert seen == [("info", "installing docker"), ("WARNING", "low memory")]


def test_a_failing_listener_doesnt_break_logging():
    def broken(label, message):
        raise RuntimeError("boom")

    InstallerLogger.add_listener(broken)
    try:
        InstallerLogger.info("still logged")
    finally:
        InstallerLogger.remove_listener(broken)


def test_terminal_uis_just_run_the_task():
    from scripts.installer.ui.tui.tui_installer_ui import TUIInstallerUI

    assert TUIInstallerUI().run_with_progress("Installing", lambda: 42) == 42

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""--maximize: how the GUI maximizes its main window."""

from gui_requirements import require_gui

require_gui()

import tkinter  # noqa: E402
from unittest import mock  # noqa: E402

from scripts.installer.ui.gui import window_placement  # noqa: E402
from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI  # noqa: E402


class FakeWindow:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def state(self, value):
        self.calls.append(('state', value))
        if self.fail:
            raise tkinter.TclError('bad state')

    def attributes(self, name, value):
        self.calls.append(('attributes', name, value))
        if self.fail:
            raise tkinter.TclError('bad attribute')

    def winfo_screenwidth(self):
        return 1920

    def winfo_screenheight(self):
        return 1080


def test_x11_uses_the_zoomed_attribute():
    window = FakeWindow()
    with mock.patch.object(window_placement.sys, 'platform', 'linux'):
        window_placement.maximize_window(window)
    assert window.calls == [('attributes', '-zoomed', True)]


def test_windows_and_macos_use_the_zoomed_state():
    for platform in ('win32', 'darwin'):
        window = FakeWindow()
        with mock.patch.object(window_placement.sys, 'platform', platform):
            window_placement.maximize_window(window)
        assert window.calls == [('state', 'zoomed')], platform


def test_without_a_window_manager_that_can_it_fills_the_screen():
    window = FakeWindow(fail=True)
    with mock.patch.object(window_placement.sys, 'platform', 'linux'), mock.patch.object(
        tkinter.Wm, 'wm_geometry'
    ) as geometry:
        window_placement.maximize_window(window)
    geometry.assert_called_once_with(window, '1920x1080+0+0')


def test_the_ui_maximizes_only_when_asked(root):
    for asked in (False, True):
        ui = GUIInstallerUI(maximize=asked)
        ui._root = root
        with mock.patch('scripts.installer.ui.gui.gui_installer_ui.maximize_window') as maximize:
            ui._maximize_if_asked()
        assert maximize.called is asked

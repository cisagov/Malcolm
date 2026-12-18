#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The review screen's Back to Settings button: only on the review screen, and it answers BACK."""

import time

from gui_requirements import require_gui

require_gui()

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS  # noqa: E402
from scripts.installer.configs.constants.enums import SummaryChoice
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig


def _settle(root, ms=250):
    done = []
    root.after(ms, lambda: done.append(True))
    while not done:
        root.update()
        time.sleep(0.005)


def test_back_to_settings_only_on_the_review_screen(root):
    from scripts.installer.ui.gui.main_window import MainWindow

    cfg, context = MalcolmConfig(), InstallContext()
    context.config_only = True
    window = MainWindow(cfg, context, MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    assert not window._back_button.winfo_manager()  # not on the settings tabs

    window.load_summary_phase(cfg, "/tmp/config", context, False)
    assert window._back_button.winfo_manager() == "pack"

    window._on_back_to_settings()
    _settle(root)
    assert window.result is SummaryChoice.BACK

    review_view = window.tab_view
    window.load_config_phase(MAIN_MENU_ITEM_KEYS)
    assert not window._back_button.winfo_manager()
    assert window.result is False
    # the review screen is gone: only the settings tab view is left in the window
    assert not review_view.winfo_exists()
    assert window.tab_view in window._main_frame.pack_slaves()

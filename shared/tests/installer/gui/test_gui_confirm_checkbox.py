#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A checkbox whose setting has META_CONFIRM_ENABLE asks before turning on, when there's something to
warn about (e.g., replacing passwords a database already uses)."""

from unittest import mock

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig

KEY = "authRegeneratePostgres"


def _checkbox(root, cfg, message):
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    cfg.set_value("authRegenerate", True)
    cfg.get_item(KEY).metadata = {**cfg.get_item(KEY).metadata, "confirm_enable": lambda _config: message}
    frame = customtkinter.CTkFrame(root)
    container = create_config_item_widget(frame, KEY, cfg.get_item(KEY), cfg)
    root.update_idletasks()
    return container._input_widget


def test_declined_stays_off(root):
    cfg = MalcolmConfig()
    checkbox = _checkbox(root, cfg, "Replace them anyway?")
    with mock.patch(
        "scripts.installer.ui.gui.components.dialog.show_confirmation_dialog", return_value=False
    ) as dialog:
        checkbox.toggle()
    dialog.assert_called_once()
    assert cfg.get_value(KEY) is False
    assert not checkbox.get()


def test_confirmed_turns_on(root):
    cfg = MalcolmConfig()
    checkbox = _checkbox(root, cfg, "Replace them anyway?")
    with mock.patch("scripts.installer.ui.gui.components.dialog.show_confirmation_dialog", return_value=True):
        checkbox.toggle()
    assert cfg.get_value(KEY) is True


def test_nothing_to_warn_about_asks_nothing(root):
    cfg = MalcolmConfig()
    checkbox = _checkbox(root, cfg, None)
    with mock.patch("scripts.installer.ui.gui.components.dialog.show_confirmation_dialog") as dialog:
        checkbox.toggle()
    dialog.assert_not_called()
    assert cfg.get_value(KEY) is True

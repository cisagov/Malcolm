#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Ctrl+A in a GUI field selects all of its text on X11.

Tk's X11 bindings give Ctrl+A to "go to the start of the line" (Home does the same), so pressing
Ctrl+A to replace a field's text moved the cursor instead. The installer's root
(tk_root.new_root) moves Ctrl+A to select-all on X11, the way Tk maps it on Windows; macOS keeps
Tk's own bindings, where Ctrl+A is the start of the line and Command+A selects all.
"""

import pytest

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig

CRON = "zeekIntelCronExpression"


def _focused_entry(root, cfg, key):
    """The setting's CTkEntry and the Tk Entry inside it, focused in a window that's showing
    (key events reach a focused widget, and the shared test root is hidden)."""
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    window = customtkinter.CTkToplevel(root)
    frame = customtkinter.CTkFrame(window)
    frame.pack()
    container = create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    container.pack()  # the caller places it
    root.update()
    entry = container._input_widget
    tk_entry = entry._entry
    tk_entry.focus_force()
    root.update()
    assert tk_entry.winfo_viewable() and tk_entry.focus_get() is tk_entry
    return entry, tk_entry


def _keys(root, tk_entry, *sequences):
    for sequence in sequences:
        tk_entry.event_generate(sequence, when="tail")
    root.update()


def _windowing_system(root):
    return root.tk.call("tk", "windowingsystem")


def test_ctrl_a_selects_all_of_the_text(root):
    if _windowing_system(root) == "aqua":
        pytest.skip("macOS keeps Ctrl+A as the start of the line (Command+A selects all)")
    cfg = MalcolmConfig()
    entry, tk_entry = _focused_entry(root, cfg, CRON)
    tk_entry.icursor(3)

    _keys(root, tk_entry, "<Control-a>")
    assert tk_entry.selection_present()
    assert (tk_entry.index("sel.first"), tk_entry.index("sel.last")) == (0, len(entry.get()))


def test_ctrl_a_then_typing_replaces_the_text(root):
    if _windowing_system(root) == "aqua":
        pytest.skip("macOS keeps Ctrl+A as the start of the line (Command+A selects all)")
    cfg = MalcolmConfig()
    entry, tk_entry = _focused_entry(root, cfg, CRON)

    _keys(root, tk_entry, "<Control-a>", "<KeyPress-5>")
    assert entry.get() == "5"


def test_home_still_goes_to_the_start_of_the_line(root):
    cfg = MalcolmConfig()
    entry, tk_entry = _focused_entry(root, cfg, CRON)
    tk_entry.icursor("end")

    _keys(root, tk_entry, "<Home>")
    assert tk_entry.index("insert") == 0
    assert not tk_entry.selection_present()


def test_macos_keeps_ctrl_a_as_the_start_of_the_line(root):
    if _windowing_system(root) != "aqua":
        pytest.skip("only macOS keeps Tk's own Ctrl+A")
    cfg = MalcolmConfig()
    entry, tk_entry = _focused_entry(root, cfg, CRON)
    tk_entry.icursor("end")

    _keys(root, tk_entry, "<Control-a>")
    assert tk_entry.index("insert") == 0
    assert not tk_entry.selection_present()

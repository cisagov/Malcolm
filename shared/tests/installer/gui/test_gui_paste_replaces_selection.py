#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Pasting into a GUI entry replaces its selected text.

Tk's own Entry binding for <<Paste>> leaves the selection in place on X11 and pastes at the
cursor, so selecting a setting's text and pressing Ctrl+V added to it instead of replacing it.
The installer's root (tk_root.new_root) binds <<Paste>> for every entry to replace the selection,
as Tk already does on Windows and macOS.
"""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig

CRON = "zeekIntelCronExpression"
FEEDS = "zeekPullIntelligenceFeeds"
ON_STARTUP = "zeekIntelOnStartup"


def _entry(root, cfg, key):
    """The setting's CTkEntry and the Tk Entry inside it (which gets the keyboard events).

    The entry goes in a window that's showing: the shared test root is hidden, and a generated
    <<Paste>> doesn't reach an entry in a hidden window unless it has a selection.
    """
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    window = customtkinter.CTkToplevel(root)
    frame = customtkinter.CTkFrame(window)
    frame.pack()
    container = create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    container.pack()  # the caller places it
    root.update()
    entry = container._input_widget
    assert entry._entry.winfo_viewable()
    return entry, entry._entry


def _paste(root, tk_entry, text):
    root.clipboard_clear()
    root.clipboard_append(text)
    tk_entry.event_generate("<<Paste>>")
    root.update_idletasks()


def test_paste_over_all_the_text_replaces_it(root):
    # the case that was reported: feeds stay on through cron alone, and the cron is replaced in
    # one step, without a blank in between that would turn the feeds off and close the section
    cfg = MalcolmConfig()
    cfg.set_value(ON_STARTUP, False)
    entry, tk_entry = _entry(root, cfg, CRON)
    assert entry.get() == "0 0 * * *"

    tk_entry.selection_range(0, "end")
    tk_entry.icursor(0)
    _paste(root, tk_entry, "0 3 * * *")
    assert entry.get() == "0 3 * * *"
    assert not tk_entry.selection_present()

    entry._installer_commit()
    assert cfg.get_value(CRON) == "0 3 * * *"
    assert cfg.get_value(FEEDS) is True


def test_paste_over_part_of_the_text_replaces_that_part(root):
    cfg = MalcolmConfig()
    entry, tk_entry = _entry(root, cfg, CRON)

    tk_entry.selection_range(2, 3)  # the hour's "0"
    tk_entry.icursor(3)
    _paste(root, tk_entry, "4")
    assert entry.get() == "0 4 * * *"
    assert tk_entry.index("insert") == 3


def test_paste_without_a_selection_inserts_at_the_cursor(root):
    cfg = MalcolmConfig()
    entry, tk_entry = _entry(root, cfg, CRON)

    tk_entry.selection_clear()
    tk_entry.icursor(1)
    _paste(root, tk_entry, "5")
    assert entry.get() == "05 0 * * *"


def test_paste_with_an_empty_clipboard_changes_nothing(root):
    cfg = MalcolmConfig()
    entry, tk_entry = _entry(root, cfg, CRON)

    tk_entry.selection_range(0, "end")
    root.clipboard_clear()
    tk_entry.event_generate("<<Paste>>")
    root.update_idletasks()
    assert entry.get() == "0 0 * * *"
    assert tk_entry.selection_present()


def test_paste_replaces_the_selection_in_a_password_entry(root):
    cfg = MalcolmConfig()
    cfg.set_value("netboxMode", "remote")  # the token only applies to a remote NetBox
    entry, tk_entry = _entry(root, cfg, "netboxToken")  # a masked entry without a confirm field
    assert tk_entry.cget("show") == "*"
    tk_entry.insert(0, "old-secret")
    tk_entry.selection_range(0, "end")
    _paste(root, tk_entry, "new-secret")
    assert entry.get() == "new-secret"

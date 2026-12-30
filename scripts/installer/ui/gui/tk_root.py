#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Creating the GUI installer's Tk root.

Input methods are turned off. With an input method like ibus, Tk creates an input context for
the windows it makes, and the main window has hundreds of widgets: building it kept ibus-daemon
busy and made the window several times slower to appear and to switch tabs. The installer's
fields (hostnames, paths, numbers, passwords) don't need an IME; the trade-off is that typing
through one (e.g., CJK input) won't work in them.

Pasting into an entry replaces its selected text on every platform (see _paste_over_selection),
and on X11 Ctrl+A selects all of it (see _select_all_on_ctrl_a).
"""

import os
import signal
import threading

# how often (ms) the GUI runs a bit of Python so a Ctrl+C in its terminal is acted on promptly:
#   Python only runs signal handlers between bytecodes, and an idle Tk main loop can wait in
#   Tcl's C code until the next event
_INTERRUPT_CHECK_MS = 250


def _cancel_on_interrupt(signum, frame):
    """SIGINT (Ctrl+C in the terminal) ends the GUI installer.

    The default KeyboardInterrupt doesn't: raised while Tk is running one of the installer's
    callbacks, Tkinter catches it, prints it as an "Exception in Tkinter callback" and keeps going.
    SystemExit is the one exception it lets through.
    """
    from scripts.installer.utils.logger_utils import InstallerLogger

    InstallerLogger.error("Installation cancelled by user (Ctrl+C).")
    raise SystemExit(1)


def _keep_checking_for_interrupts(root) -> None:
    try:
        root.after(_INTERRUPT_CHECK_MS, _keep_checking_for_interrupts, root)
    except Exception:
        pass  # the root is gone


def end_on_interrupt(root) -> None:
    """Make Ctrl+C in the installer's terminal end the GUI (see _cancel_on_interrupt)."""
    if threading.current_thread() is not threading.main_thread():
        return  # signal handlers can only be set from the main thread
    signal.signal(signal.SIGINT, _cancel_on_interrupt)
    _keep_checking_for_interrupts(root)


def _paste_over_selection(event) -> None:
    """Paste into an entry, replacing its selected text.

    Tk's own Entry binding for <<Paste>> deletes the selection first everywhere but X11, where
    selecting text is the old X way of copying it: there it pastes at the cursor and leaves the
    selection alone, so selecting a field's text and pressing Ctrl+V added to the text instead
    of replacing it. This does what Tk does on Windows and macOS on every platform. Middle-click
    paste (<<PasteSelection>>) is a different binding and is left as it is.
    """
    import tkinter

    entry = event.widget
    try:
        text = entry.clipboard_get()
    except tkinter.TclError:
        return  # nothing on the clipboard
    try:
        entry.delete("sel.first", "sel.last")
    except tkinter.TclError:
        pass  # nothing selected
    entry.insert("insert", text)
    # keep the cursor in view, as Tk's tk::EntrySeeInsert does
    cursor = entry.index("insert")
    if cursor < entry.index("@0") or cursor > entry.index(f"@{entry.winfo_width()}"):
        entry.xview(cursor)


def _select_all_on_ctrl_a(root) -> None:
    """On X11, make Ctrl+A select all of a field's text, as it does on Windows.

    Tk's X11 bindings give Ctrl+A to "go to the start of the line" (an emacs binding; Home does
    the same) and select-all to Ctrl+/, so pressing Ctrl+A to replace a field's text moved the
    cursor instead. This moves Ctrl+A to select-all, the way Tk maps it on Windows. macOS keeps
    Tk's own bindings: there Ctrl+A is the start of the line by convention and Command+A selects
    all.
    """
    if root.tk.call("tk", "windowingsystem") != "x11":
        return
    sequences = ("<Control-Key-a>", "<Control-Lock-Key-A>")  # the second is with Caps Lock on
    root.event_delete("<<LineStart>>", *sequences)
    root.event_add("<<SelectAll>>", *sequences)


def new_root():
    """A hidden CTk root with input methods off."""
    # must be set before Tk opens the display, so it never connects to the input method
    os.environ["XMODIFIERS"] = "@im=none"

    import customtkinter

    root = customtkinter.CTk()
    root.withdraw()
    try:
        root.tk.call("tk", "useinputmethods", "-displayof", root._w, 0)
    except Exception:
        pass  # not an X11 Tk

    # a class binding, so it covers every entry in every window of this Tk, including CTkEntry's
    root.bind_class("Entry", "<<Paste>>", _paste_over_selection)
    _select_all_on_ctrl_a(root)

    # the Malcolm icon until the main window knows the run profile (it sets it again)
    from scripts.installer.ui.gui.app_icon import apply_window_icon

    apply_window_icon(root, None)
    end_on_interrupt(root)
    return root

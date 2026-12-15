#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Creating the GUI installer's Tk root.

Input methods are turned off. With an input method like ibus, Tk creates an input context for
the windows it makes, and the main window has hundreds of widgets: building it kept ibus-daemon
busy and made the window several times slower to appear and to switch tabs. The installer's
fields (hostnames, paths, numbers, passwords) don't need an IME; the trade-off is that typing
through one (e.g., CJK input) won't work in them.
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

    # the Malcolm icon until the main window knows the run profile (it sets it again)
    from scripts.installer.ui.gui.app_icon import apply_window_icon

    apply_window_icon(root, None)
    end_on_interrupt(root)
    return root

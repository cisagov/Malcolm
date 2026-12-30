#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Where the GUI installer's windows appear.

Every window goes to the same place: centered over its parent when the parent is showing,
otherwise centered on the monitor the mouse pointer is on. Tk only knows the size of the whole
desktop (both monitors together, on X11), so the monitors come from `xrandr --listactivemonitors`
on Linux; without it, windows center on the whole desktop as before.

The geometry math is kept free of tkinter so the headless tests can cover it.
"""

import functools
import re
import shutil
import subprocess
import sys
from typing import List, Optional, Tuple

Rect = Tuple[int, int, int, int]  # x, y, width, height

# " 1: +HDMI-1 1920/527x1080/296+2560+0  HDMI-1"
_XRANDR_MONITOR_RE = re.compile(r"\s(\d+)/\d+x(\d+)/\d+([+-]\d+)([+-]\d+)\s")


def parse_xrandr_monitors(text: str) -> List[Rect]:
    """Monitor rectangles from `xrandr --listactivemonitors` output."""
    return [
        (int(m.group(3)), int(m.group(4)), int(m.group(1)), int(m.group(2)))
        for m in (_XRANDR_MONITOR_RE.search(line + " ") for line in text.splitlines())
        if m
    ]


def monitor_containing(monitors: List[Rect], x: int, y: int) -> Optional[Rect]:
    for rect in monitors:
        mx, my, mw, mh = rect
        if (mx <= x < mx + mw) and (my <= y < my + mh):
            return rect
    return None


def centered_in(area: Rect, width: int, height: int, bounds: Optional[Rect] = None) -> Tuple[int, int]:
    """Top-left corner that centers a width x height window in area, kept inside bounds (default: area)."""
    ax, ay, aw, ah = area
    x = ax + (aw - width) // 2
    y = ay + (ah - height) // 2
    bx, by, bw, bh = bounds or area
    x = max(bx, min(x, bx + bw - width))
    y = max(by, min(y, by + bh - height))
    return x, y


@functools.lru_cache(maxsize=1)
def desktop_monitors() -> Tuple[Rect, ...]:
    """The active monitors' rectangles on X11 (Linux), or () if they can't be determined."""
    if not sys.platform.startswith("linux") or not shutil.which("xrandr"):
        return ()
    try:
        output = subprocess.run(
            ["xrandr", "--listactivemonitors"], capture_output=True, text=True, timeout=3, check=False
        ).stdout
    except Exception:
        return ()
    return tuple(parse_xrandr_monitors(output))


def _window_scaling(window) -> float:
    try:
        import customtkinter

        return float(customtkinter.ScalingTracker.get_window_scaling(window))
    except Exception:
        return 1.0


def place_window(window, width: Optional[int] = None, height: Optional[int] = None, over=None) -> None:
    """Move window (size width x height as given to CTk's geometry(), else its requested size)
    to the center of `over` if that's a showing window, else of the monitor with the pointer."""
    import tkinter

    try:
        window.update_idletasks()
        scaling = _window_scaling(window)
        pixel_width = round(width * scaling) if width else window.winfo_reqwidth()
        pixel_height = round(height * scaling) if height else window.winfo_reqheight()
        desktop = (0, 0, window.winfo_screenwidth(), window.winfo_screenheight())
        monitors = list(desktop_monitors())

        if over is not None and over.winfo_ismapped():
            area = (over.winfo_rootx(), over.winfo_rooty(), over.winfo_width(), over.winfo_height())
            center_x, center_y = area[0] + area[2] // 2, area[1] + area[3] // 2
        else:
            center_x, center_y = window.winfo_pointerxy()
            area = monitor_containing(monitors, center_x, center_y) or desktop
        bounds = monitor_containing(monitors, center_x, center_y) or desktop

        x, y = centered_in(area, pixel_width, pixel_height, bounds)
        # tkinter's own wm_geometry: CTk's geometry() would apply its scaling to the position too
        tkinter.Wm.wm_geometry(window, f"+{x}+{y}")
    except Exception:
        pass  # placement is cosmetic; the window manager's choice is fine


def maximize_window(window) -> None:
    """Maximize window the way the platform does it: the zoomed state on Windows and macOS, the
    -zoomed attribute on X11. Without a window manager that can, it fills the screen instead."""
    import tkinter

    try:
        if sys.platform.startswith(("win", "darwin")):
            window.state("zoomed")
        else:
            window.attributes("-zoomed", True)
    except tkinter.TclError:
        # tkinter's own wm_geometry: CTk's geometry() would apply its scaling to it
        tkinter.Wm.wm_geometry(window, f"{window.winfo_screenwidth()}x{window.winfo_screenheight()}+0+0")


def present_dialog(dialog, parent=None) -> None:
    """Show a dialog in front, focused and modal, whether or not its parent window is showing.

    Tk maps a window that's transient for a hidden (withdrawn) parent in the parent's state, so it
    stays hidden, and the caller's wait_window() then waits forever: the GUI's yes/no questions
    before the main window appears (e.g., "Found Malcolm tarball...") never showed. So a dialog is
    only made transient for a parent that's showing, and it's always shown explicitly. The grab
    (modality) is retried once if the dialog isn't viewable yet, since grab_set() fails until it is.
    """

    def attempt(step, *args):
        try:
            step(*args)
            return True
        except Exception:
            return False

    try:
        if parent is not None and parent.winfo_viewable():
            dialog.transient(parent)
    except Exception:
        pass
    attempt(dialog.deiconify)
    attempt(dialog.lift)
    if attempt(dialog.attributes, "-topmost", True):
        attempt(dialog.after, 150, lambda: attempt(dialog.attributes, "-topmost", False))
    attempt(dialog.focus_force)
    attempt(dialog.update_idletasks)
    if not attempt(dialog.grab_set):
        attempt(dialog.after, 100, lambda: attempt(dialog.grab_set))

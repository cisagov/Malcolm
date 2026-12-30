#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025 Battelle Energy Alliance, LLC.  All rights reserved.

"""Visual validation state management for GUI widgets."""

import tkinter as tk
import customtkinter

from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.ui.gui.components.styles import (
    COLOR_ERROR,
    ERROR_BORDER_COLOR,
    ERROR_BORDER_WIDTH,
)

# where mark_error_border keeps a widget's own border for restore_border
_NORMAL_BORDER_ATTR = "_installer_normal_border"


def _configure_supported(widget, **kwargs):
    """Configure widget with supported kwargs only, ignore unsupported.

    This is a best-effort function for setting visual properties on widgets
    that may or may not support all configuration options.
    """
    try:
        widget.configure(**kwargs)
        return
    except tk.TclError:
        # Expected: widget doesn't support some options, fall through to filter
        pass
    except Exception as e:
        InstallerLogger.debug(f"Unexpected error configuring widget: {e}")
        return

    try:
        supported = set(widget.configure().keys())
    except Exception as e:
        InstallerLogger.debug(f"Could not get widget config keys: {e}")
        return

    filtered = {key: value for key, value in kwargs.items() if key in supported}
    if not filtered:
        return
    try:
        widget.configure(**filtered)
    except Exception as e:
        InstallerLogger.debug(f"Failed to configure filtered widget options: {e}")


def mark_error_border(widget, only_if_drawn: bool = False) -> None:
    """Turn a widget's border red, keeping its own border so restore_border can put it back.

    With only_if_drawn, a widget that draws no border (a label, a layout frame) is left alone
    instead of getting one. Marking a widget twice keeps the border from before the first time.
    """
    if not hasattr(widget, _NORMAL_BORDER_ATTR):
        try:
            normal = (widget.cget("border_color"), widget.cget("border_width"))
        except Exception:
            return  # the widget has no border
        if only_if_drawn and not normal[1]:
            return
        setattr(widget, _NORMAL_BORDER_ATTR, normal)
    _configure_supported(widget, border_color=ERROR_BORDER_COLOR, border_width=ERROR_BORDER_WIDTH)


def restore_border(widget) -> None:
    """Put back the border a widget had before mark_error_border. Does nothing to unmarked widgets."""
    normal = getattr(widget, _NORMAL_BORDER_ATTR, None)
    if normal is None:
        return
    delattr(widget, _NORMAL_BORDER_ATTR)
    _configure_supported(widget, border_color=normal[0], border_width=normal[1])


def show_validation_error(widget, error_label, message: str):
    """Show red border and error message on widget. Fail loudly.

    Args:
        widget: The input widget to mark as invalid
        error_label: The label widget to display the error message
        message: The error message to display
    """
    # Set red border on input widget
    mark_error_border(widget)

    # Show error message
    error_label.configure(text=f"⚠ {message}", text_color=COLOR_ERROR)
    error_label.grid()


def clear_validation_error(widget, error_label):
    """Clear validation error state from widget.

    Args:
        widget: The input widget to clear error state from
        error_label: The label widget to hide
    """
    # Back to the widget's own border (a widget that wasn't marked keeps the border it has)
    restore_border(widget)

    # Hide error message
    error_label.configure(text="")
    error_label.grid_remove()

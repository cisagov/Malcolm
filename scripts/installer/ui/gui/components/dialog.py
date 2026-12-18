#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Dialog Components
===============

Custom dialog components for the Malcolm installer GUI.
"""

import customtkinter

from scripts.installer.ui.gui.window_placement import place_window, present_dialog


def show_message_dialog(parent, message, title="Message", message_type="info", width=400, height=200):
    """
    Display a modal message dialog using customtkinter.

    Args:
        parent: The parent window/widget
        message (str): The message to display
        title (str): The dialog title (default: "Message")
        message_type (str): Type of message - "info", "warning", "error" (default: "info")
        width (int): Dialog width in pixels (default: 400)
        height (int): Dialog height in pixels (default: 200)
    """
    dialog = customtkinter.CTkToplevel(parent)
    dialog.title(title)
    dialog.geometry(f"{width}x{height}")
    place_window(dialog, width, height, over=parent)
    present_dialog(dialog, parent)

    label = customtkinter.CTkLabel(dialog, text=message, wraplength=width - 50)
    label.pack(padx=20, pady=20, fill="both", expand=True)

    button = customtkinter.CTkButton(dialog, text="OK", command=dialog.destroy)
    button.pack(pady=(0, 20))

    dialog.wait_window()


def show_error_dialog(parent, message, title="Error", width=400, height=200):
    """
    Display a modal error dialog using customtkinter.

    Args:
        parent: The parent window/widget
        message (str): The error message to display
        title (str): The dialog title (default: "Error")
        width (int): Dialog width in pixels (default: 400)
        height (int): Dialog height in pixels (default: 200)
    """
    show_message_dialog(parent, message, title=title, message_type="error", width=width, height=height)


def show_confirmation_dialog(
    parent,
    message,
    title="Confirm",
    width=400,
    height=200,
    ok_text="OK",
    cancel_text="Cancel",
    accent_colors=None,
):
    """
    Display a modal confirmation dialog with OK and Cancel buttons.

    Args:
        parent: The parent window/widget
        message (str): The confirmation message to display
        title (str): The dialog title (default: "Confirm")
        width (int): Dialog width in pixels (default: 400)
        height (int): Dialog height in pixels (default: 200)
        ok_text (str): Text for the OK button (default: "OK")
        cancel_text (str): Text for the Cancel button (default: "Cancel")
        accent_colors (dict): Optional dict with 'primary', 'hover', 'text' color keys

    Returns:
        True if OK was pressed, False if Cancel was pressed, or None if the window was closed
        (its close button) without either; None is falsy, so callers that only care about OK
        can treat it like Cancel
    """
    result = [None]  # list wrapper so inner callbacks can mutate

    dialog = customtkinter.CTkToplevel(parent)
    dialog.title(title)
    dialog.geometry(f"{width}x{height}")
    place_window(dialog, width, height, over=parent)
    present_dialog(dialog, parent)

    # Message
    label = customtkinter.CTkLabel(dialog, text=message, wraplength=width - 50)
    label.pack(padx=20, pady=20, fill="both", expand=True)

    # Button frame
    button_frame = customtkinter.CTkFrame(dialog, fg_color="transparent")
    button_frame.pack(padx=20, pady=(0, 20), fill="x")

    # Set result and close dialog
    def on_ok():
        result[0] = True
        dialog.destroy()

    def on_cancel():
        result[0] = False
        dialog.destroy()

    # Button styling with accent colors
    button_kwargs = {}
    if accent_colors:
        button_kwargs = {
            "fg_color": accent_colors.get("primary"),
            "hover_color": accent_colors.get("hover"),
            "text_color": accent_colors.get("text"),
        }

    # OK button
    ok_button = customtkinter.CTkButton(
        button_frame, text=ok_text, command=on_ok, width=100, **button_kwargs
    )
    ok_button.pack(side="left", padx=(0, 10))

    # Cancel button
    cancel_button = customtkinter.CTkButton(
        button_frame, text=cancel_text, command=on_cancel, width=100, **button_kwargs
    )
    cancel_button.pack(side="right")

    # Wait for the dialog to be closed
    dialog.wait_window()

    return result[0]

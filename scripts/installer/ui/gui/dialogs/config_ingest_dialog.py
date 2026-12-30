#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025 Battelle Energy Alliance, LLC.  All rights reserved.

"""The GUI's startup "Load Existing Settings?" dialog.

Like the TUI/DUI prompt, it only decides which directory of .env files (if any) to load; it doesn't
load them. install.py loads every configuration source together afterward
(load_configuration_sources), so precedence and the dependency rules apply the same way.

Settings are always saved to this Malcolm's settings directory (the output directory). "Copy
Settings From…" only changes where they're read from.
"""

import os
from typing import List, Optional, Tuple

import customtkinter
from tkinter import filedialog

from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.ui.gui.components.dialog import show_message_dialog, show_confirmation_dialog
from scripts.installer.ui.gui.window_placement import place_window, present_dialog

# which version of the dialog to show (see settings_prompt_kind)
PROMPT_FOUND = "found"
PROMPT_NOT_FOUND = "not_found"


def env_files_in(directory: Optional[str]) -> List[str]:
    """The .env files (not .env.example templates) in directory, sorted; [] if it can't be read."""
    try:
        return sorted(f for f in os.listdir(directory) if f.endswith(".env"))
    except Exception:
        return []


def copy_source_problem(directory: Optional[str]) -> Optional[str]:
    """Why directory can't be copied from, or None if it can (it has .env files)."""
    if not directory or not os.path.isdir(directory):
        return f"Not a directory:\n{directory}"
    if not env_files_in(directory):
        return f"No Malcolm settings (.env files) were found in:\n{directory}"
    return None


def settings_prompt_kind(input_dir: str, default_dir: str) -> Optional[str]:
    """Which dialog to show at startup, or None to start from defaults without asking.

    Matches the TUI: ask when the input directory has settings. When it has none, a first install
    using the default directory just starts from defaults; an input directory given on the command
    line (--environment-dir-input) gets told nothing was found there.
    """
    if env_files_in(input_dir):
        return PROMPT_FOUND
    if os.path.abspath(input_dir) != os.path.abspath(default_dir):
        return PROMPT_NOT_FOUND
    return None


def show_load_settings_dialog(
    parent: customtkinter.CTk,
    input_dir: str,
    output_dir: str,
    kind: str = PROMPT_FOUND,
) -> Tuple[bool, Optional[str]]:
    """Ask whether to start from saved settings or Malcolm's defaults.

    Args:
        parent: Parent CTk window
        input_dir: Directory the settings would be loaded from
        output_dir: Malcolm's settings directory, where settings are saved at the end
        kind: PROMPT_FOUND or PROMPT_NOT_FOUND (from settings_prompt_kind)

    Returns:
        (success, env_dir_to_load): success is False if the user cancelled; env_dir_to_load is the
        directory of .env files to load, or None to start from defaults
    """
    return LoadSettingsDialog(parent, input_dir, output_dir, kind).run()


class LoadSettingsDialog:
    """Modal dialog: load this Malcolm's settings, start fresh from defaults, or copy settings from elsewhere."""

    def __init__(self, parent, input_dir: str, output_dir: str, kind: str = PROMPT_FOUND):
        self.parent = parent
        self.input_dir = input_dir
        self.output_dir = output_dir
        self.kind = kind
        self.dialog = None
        # (success, env_dir_to_load) once the user has chosen; None while undecided
        self.result: Optional[Tuple[bool, Optional[str]]] = None

    # --- choices (no widgets touched, so the tests can drive them) ---

    def choose_load(self) -> None:
        InstallerLogger.info(f"Will load existing settings from: {self.input_dir}")
        self.result = (True, self.input_dir)

    def choose_defaults(self) -> None:
        InstallerLogger.info("Starting from Malcolm's default settings")
        self.result = (True, None)

    def choose_cancel(self) -> None:
        self.result = (False, None)

    def choose_copy_from(self, directory: Optional[str]) -> bool:
        """Copy settings from directory, after checking it and confirming. False leaves the dialog open."""
        if not directory:
            return False  # picker cancelled
        problem = copy_source_problem(directory)
        if problem:
            show_message_dialog(self.dialog, problem, title="Can't Copy Settings", message_type="error", width=480)
            return False
        confirmed = show_confirmation_dialog(
            self.dialog,
            (
                f"Copy settings from:\n{directory}\n\n"
                f"They'll be saved to this Malcolm's settings directory when you finish:\n{self.output_dir}"
            ),
            title="Copy Settings",
            width=520,
            height=230,
            ok_text="Copy Settings",
            cancel_text="Back",
        )
        if not confirmed:
            return False
        InstallerLogger.info(f"Will copy settings from {directory} (saving to {self.output_dir})")
        self.result = (True, directory)
        return True

    # --- the window ---

    def _text(self) -> Tuple[str, str]:
        if self.kind == PROMPT_NOT_FOUND:
            heading = "No Saved Settings Found"
            body = (
                f"No Malcolm settings were found in:\n{self.input_dir}\n\n"
                "Start from Malcolm's defaults, or copy settings from another directory."
            )
        else:
            heading = "Load Existing Settings?"
            body = (
                f"Malcolm already has settings saved in:\n{self.input_dir}\n\n"
                "Start from those settings and change what you need, or start fresh from Malcolm's "
                "defaults. Nothing is written until you save at the end."
            )
        if os.path.abspath(self.input_dir) != os.path.abspath(self.output_dir):
            body += f"\n\nSettings will be saved to:\n{self.output_dir}"
        return heading, body

    def run(self) -> Tuple[bool, Optional[str]]:
        dialog = customtkinter.CTkToplevel(self.parent)
        dialog.withdraw()  # shown once its contents are built, not as an empty window first
        self.dialog = dialog
        dialog.title("Malcolm Settings")
        dialog.protocol("WM_DELETE_WINDOW", lambda: self._close(self.choose_cancel))

        heading, body = self._text()
        content = customtkinter.CTkFrame(dialog, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=20, pady=20)
        customtkinter.CTkLabel(content, text=heading, font=("Helvetica", 16, "bold")).pack(anchor="w", pady=(0, 10))
        customtkinter.CTkLabel(content, text=body, wraplength=560, justify="left", anchor="w").pack(
            anchor="w", fill="x", pady=(0, 20)
        )

        buttons = customtkinter.CTkFrame(content, fg_color="transparent")
        buttons.pack(fill="x")
        secondary = {"fg_color": "transparent", "border_width": 1, "text_color": ("gray10", "gray90")}

        if self.kind == PROMPT_FOUND:
            customtkinter.CTkButton(
                buttons, text="Load Settings", command=lambda: self._close(self.choose_load)
            ).pack(side="left", padx=(0, 8))
            customtkinter.CTkButton(
                buttons, text="Start Fresh With Defaults", command=lambda: self._close(self.choose_defaults), **secondary
            ).pack(side="left", padx=(0, 8))
        else:
            customtkinter.CTkButton(
                buttons, text="Start With Defaults", command=lambda: self._close(self.choose_defaults)
            ).pack(side="left", padx=(0, 8))

        customtkinter.CTkButton(
            buttons, text="Cancel", command=lambda: self._close(self.choose_cancel), fg_color="gray"
        ).pack(side="right")
        customtkinter.CTkButton(buttons, text="Copy Settings From…", command=self._on_copy, **secondary).pack(
            side="right", padx=(0, 8)
        )

        # size to the content, then center on the monitor with the pointer (the parent is hidden)
        place_window(dialog, over=self.parent)
        present_dialog(dialog, self.parent)

        dialog.wait_window()
        return self.result or (False, None)

    def _close(self, choose) -> None:
        choose()
        self.dialog.destroy()

    def _on_copy(self) -> None:
        start = self.input_dir if os.path.isdir(self.input_dir) else os.path.expanduser("~")
        directory = filedialog.askdirectory(
            parent=self.dialog,
            title="Copy Settings From Another Directory",
            initialdir=start,
            mustexist=True,
        )
        if self.choose_copy_from(directory):
            self.dialog.destroy()

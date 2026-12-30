#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""
Presentation arguments for the Malcolm installer.

Defines interface mode flags (TUI/DUI/GUI) and non-interactive mode.
"""


def add_presentation_args(parser):
    """
    Add GUI arguments to the parser

    Args:
        parser: ArgumentParser to add arguments to
    """

    # Keep UI mode arguments here as they are fundamental to installer operation
    mode_group = parser.add_argument_group(title="Interface Mode (mutually exclusive)")

    # Add debug UI flag
    # mode_group.add_argument(
    #     '--debug-ui',
    #     action='store_true',
    #     dest='debug_ui',
    #     help='Enable UI debug mode with additional menu options for analyzing menu structure'
    # )

    # Add UI mode arguments
    mode_exclusive_group = mode_group.add_mutually_exclusive_group()
    mode_exclusive_group.add_argument(
        "--tui",
        action="store_true",
        help="Run in command-line text-based interface mode (the default when neither the GUI nor the DUI can run)",
    )
    mode_exclusive_group.add_argument(
        "--dui",
        action="store_true",
        help="Run in python dialogs text-based user interface mode (requires python dialogs; the default when the GUI can't run)",
    )
    mode_exclusive_group.add_argument(
        "--gui",
        action="store_true",
        help="Run in graphical user interface mode (requires customtkinter; the default when its libraries and a display are available)",
    )
    mode_exclusive_group.add_argument(
        "--non-interactive",
        dest="non_interactive",
        action="store_true",
        default=False,
        help="Run in non-interactive mode for unattended installations (suppresses all user prompts)",
    )
    mode_group.add_argument(
        "--maximize",
        dest="maximize",
        action="store_true",
        default=False,
        help="Show the GUI's window maximized (the other interfaces ignore it)",
    )

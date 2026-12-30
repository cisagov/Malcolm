#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Conversions between ConfigItem values and what the GUI widgets show.

Nothing here imports tkinter, so the headless installer tests can cover it. The widgets in
config_item_widget.py call these and stay thin.
"""

from enum import Enum
from typing import Any, Iterable, List, Optional, Tuple

from scripts.installer.core.config_item import str_to_list
from scripts.installer.utils.exceptions import ConfigValueValidationError

# lists show the way the TUI/DUI take them, comma-separated (str_to_list strips the spaces)
LIST_SEPARATOR = ", "


class _Unchanged:
    """Returned by parse_number_text when the text doesn't give a value to set."""

    def __repr__(self) -> str:
        return "<UNCHANGED>"


UNCHANGED = _Unchanged()


def is_list_value(value: Any) -> bool:
    return isinstance(value, (list, tuple, set))


def format_entry_text(value: Any) -> str:
    """Text for an entry widget showing value. None is blank; 0 stays "0"."""
    if value is None:
        return ""
    if is_list_value(value):
        return LIST_SEPARATOR.join(str(v) for v in value)
    return str(value)


def entry_text_matches(text: str, value: Any) -> bool:
    """Whether text already means value.

    The widgets check this before writing a model value back into an entry, so a value the user
    just committed doesn't get rewritten under the cursor (e.g., "eth0," staying as typed).
    """
    if is_list_value(value):
        return [str(v) for v in str_to_list(text)] == [str(v) for v in value]
    if isinstance(value, int) and not isinstance(value, bool):
        try:
            return int(text.strip()) == value
        except ValueError:
            return False
    return text == format_entry_text(value)


def parse_number_text(text: str, accept_blank: bool) -> Tuple[Any, Optional[str]]:
    """Parse a number entry's text the way the TUI does (whole numbers only).

    Returns (value, error). value is UNCHANGED when there's nothing to set: a blank field on an
    item that needs a value, or text that isn't a whole number (error says so).
    """
    stripped = (text or "").strip()
    if not stripped:
        return (None, None) if accept_blank else (UNCHANGED, None)
    try:
        return int(stripped), None
    except ValueError:
        return UNCHANGED, "Enter a whole number"


def choice_pairs(choices: Iterable[Any]) -> List[Tuple[str, Any]]:
    """(display text, value) for each choice. A choice is a value or a (value, display text) tuple."""
    pairs = []
    for choice in choices:
        if isinstance(choice, tuple) and len(choice) >= 2:
            pairs.append((str(choice[1]), choice[0]))
        else:
            pairs.append((str(choice), choice))
    return pairs


def _choice_key(value: Any) -> Any:
    # an Enum and its value are the same choice: InstallContext offers the Docker install methods
    #   as strings ("repository") and stores the Enum it converts them to
    return value.value if isinstance(value, Enum) else value


def display_for_value(pairs: List[Tuple[str, Any]], value: Any) -> str:
    """Display text of the choice whose value is value, or "" when none is (nothing picked yet)."""
    for display, choice_value in pairs:
        if _choice_key(choice_value) == _choice_key(value):
            return display
    return ""


def validation_message(error: Exception) -> str:
    """What to show the user for an error from set_value: the validator's message, not the key or repr."""
    if isinstance(error, ConfigValueValidationError):
        return getattr(error, "message", "") or "Invalid value"
    return str(error) or error.__class__.__name__


def progress_status_text(entries, status_labels, max_length: int = 110) -> Optional[str]:
    """The progress screen's status line: the latest entry with one of status_labels, first
    non-blank line of its message, shortened to max_length; None if there's none."""
    for label, message in reversed(list(entries)):
        if label not in status_labels:
            continue
        first = next((line.strip() for line in str(message).splitlines() if line.strip()), "")
        if first:
            return first if len(first) <= max_length else first[: max_length - 1] + "…"
    return None

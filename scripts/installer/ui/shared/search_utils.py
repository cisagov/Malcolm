#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Build and format search results consistently across UIs."""

import re
from typing import List, Optional

from scripts.installer.ui.shared.labels import setting_display_label

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(strip=False)
    _HAS_COLORAMA = True
except ImportError:  # pragma: no cover - colorama optional in some environments
    Fore = Style = None  # type: ignore
    _HAS_COLORAMA = False


_GROUP_LABEL_STRIP_RE = re.compile(r'^(?:Enable |Use )| Mode$')


def strip_group_label(label: str) -> str:
    """Turn an item label into the short group name used for its submenu."""
    return _GROUP_LABEL_STRIP_RE.sub('', label or '')


def group_nav_label(label: str) -> str:
    """Label of the menu entry that opens an item's child settings (e.g. 'Zeek Analysis Settings')."""
    return strip_group_label(label) + " Settings"


def _get_node(malcolm_config, key: str):
    """The config item or menu item for key (None if neither)."""
    return malcolm_config.get_item(key) or malcolm_config.get_menu_item(key)


def get_ancestor_keys(malcolm_config, key: str) -> List[str]:
    """Return the ui_parent chain for key, ordered root first, excluding key itself.

    The chain runs through both config items and menu items, up to the top-level menu.
    """
    chain: List[str] = []
    seen = {key}
    node = _get_node(malcolm_config, key)
    while node and node.ui_parent and node.ui_parent not in seen:
        parent_key = node.ui_parent
        seen.add(parent_key)
        chain.insert(0, parent_key)
        node = _get_node(malcolm_config, parent_key)
    return chain


def menu_entry_label(malcolm_config, key: str) -> str:
    """Label of the menu entry that opens key's children, for a config item or a menu item."""
    item = malcolm_config.get_item(key)
    if item:
        return group_nav_label(item.label or key)
    menu_item = malcolm_config.get_menu_item(key)
    label = (menu_item.label if menu_item else None) or key
    return label if label.endswith(" Settings") else f"{label} Settings"


def format_menu_path(
    malcolm_config,
    key: str,
    separator: str = " › ",
    root_label: str = "Main",
) -> str:
    """Describe where key lives as the sequence of menu entries leading to it.

    Each ancestor appears under the name of the submenu entry the user selects
    to reach its children, so the path reads the same as the menus themselves.
    """
    parts = [root_label]
    for ancestor_key in get_ancestor_keys(malcolm_config, key):
        parts.append(menu_entry_label(malcolm_config, ancestor_key))
    return separator.join(parts)


def find_gating_ancestor(malcolm_config, key: str) -> Optional[str]:
    """Return the nearest visible ancestor of a hidden item.

    That ancestor's value is what keeps the item hidden, so it is the setting
    the user needs to change to reveal it. Returns None when no ancestor is
    visible (or the item has no ancestors).
    """
    for ancestor_key in reversed(get_ancestor_keys(malcolm_config, key)):
        # only config items have a value to change; menu items are skipped
        if malcolm_config.get_item(ancestor_key) and malcolm_config.is_item_visible(ancestor_key):
            return ancestor_key
    return None


def _dependency_label_string(malcolm_config, keys: List[str]) -> str:
    """Return dependency labels joined with arrows."""

    if not keys:
        return ""

    return " -> ".join(setting_display_label(malcolm_config, dep_key) for dep_key in keys)


def _build_menu_item_path(malcolm_config, menu_item_key: str) -> List[str]:
    """Build the full path from root to the given MenuItem by traversing up the hierarchy.
    
    Args:
        malcolm_config: MalcolmConfig instance
        menu_item_key: The key of the MenuItem to build the path for
        
    Returns:
        List of MenuItem labels from root to the given MenuItem (most specific last)
    """
    path: List[str] = []
    current_key = menu_item_key
    
    # Traverse up the MenuItem hierarchy
    visited = set()  # Prevent infinite loops
    while current_key and current_key not in visited:
        visited.add(current_key)
        menu_item = malcolm_config.get_menu_item(current_key)
        if menu_item:
            # Ensure "Settings" is appended for MenuItems
            label = menu_item.label or current_key
            if not label.endswith(" Settings"):
                label = f"{label} Settings"
            path.insert(0, label)  # Insert at beginning to build from root
            current_key = menu_item.ui_parent
        else:
            break
    
    return path


def _resolve_depends_on(malcolm_config, dep_chain: List[str], ui_parent: Optional[str]) -> str:
    dep_text = _dependency_label_string(malcolm_config, dep_chain)
    if dep_text:
        return dep_text
    if ui_parent:
        parent_menu = malcolm_config.get_menu_item(ui_parent)
        if parent_menu:
            label = parent_menu.label or ui_parent
            if not label.endswith(" Settings"):
                label = f"{label} Settings"
            return label
        parent_item = malcolm_config.get_item(ui_parent)
        return parent_item.label if parent_item else ui_parent
    return "None"


def format_search_results_text(
    malcolm_config,
    search_term: str,
    displayed_keys: List[str],
    debug_mode: bool = False,
    include_numbers: bool = True,
    colorize: bool = True,
) -> str:
    """Build a human-readable search results report matching TUI behavior.

    Args:
        malcolm_config: MalcolmConfig instance
        search_term: term to search keys/labels
        displayed_keys: flattened list of currently visible keys (for numbering)
        debug_mode: include extra details (counts summary)
        include_numbers: when True, prefix visible items with their menu number
        colorize: include ANSI color codes for status values when True

    Returns:
        Multi-line string representing the results
    """
    results = malcolm_config.search_items(search_term)
    if not results:
        return f"No configuration items found matching '{search_term}'"

    lines: List[str] = []
    lines.append(f"--- Search Results for '{search_term}' ---")

    visible_count = hidden_count = collapsed_count = section_count = 0
    rows: List[str] = []

    names = [result["label"] or result["key"] for result in results]
    name_width = max(len("Name"), *(len(name) for name in names))
    status_values = {"visible", "hidden", "collapsed", "section"}
    status_width = max(len("Status"), *(len(value) for value in status_values))
    item_width = max(len("Item"), 4)

    header = f"{'Item':>{item_width}}  " f"{'Name':<{name_width}}  " f"{'Status':<{status_width}} " "Depends On"
    rows.append(header)

    def format_status_cell(status: str) -> str:
        padded = status.ljust(status_width)
        if not colorize or not _HAS_COLORAMA:
            return padded

        if status == "visible":
            color = Fore.GREEN
        elif status == "hidden":
            color = Fore.RED
        elif status == "collapsed":
            color = Fore.YELLOW
        elif status == "section":
            color = Fore.CYAN
        else:
            color = ""

        reset = Style.RESET_ALL if color else ""
        return f"{color}{padded}{reset}"

    for result in results:
        key = result["key"]
        label = result["label"] or key
        visible = result["visible"]
        ui_parent = result["ui_parent"]
        dep_chain = result["dependency_chain"]
        is_menu = result.get("item_type") == "menu"

        status: str
        depends_on: str
        item_token: str

        if is_menu:
            section_count += 1
            status = "section"
            menu_path = _build_menu_item_path(malcolm_config, ui_parent) if ui_parent else []
            depends_on = " -> ".join(menu_path) if menu_path else "(top-level)"
            item_token = "-"
        else:
            # An item is on screen only if its rules show it AND every menu item above it is
            #   expanded (nested menus included); otherwise point at the menus to open.
            collapsed_menus = [
                a
                for a in get_ancestor_keys(malcolm_config, key)
                if malcolm_config.get_menu_item(a) and not malcolm_config.is_menu_item_expanded(a)
            ]
            menu_ancestors = [a for a in get_ancestor_keys(malcolm_config, key) if malcolm_config.get_menu_item(a)]
            menu_item_parent = bool(collapsed_menus)
            is_visible_in_ui = visible and not collapsed_menus

            if is_visible_in_ui:
                visible_count += 1
                status = "visible"
                depends_on = "None"
            elif menu_item_parent and visible:
                # available, just inside collapsed sections: list the sections that lead to it
                collapsed_count += 1
                status = "collapsed"
                depends_on = " -> ".join(menu_entry_label(malcolm_config, a) for a in menu_ancestors)
            else:
                hidden_count += 1
                status = "hidden"
                depends_on = _resolve_depends_on(malcolm_config, dep_chain, ui_parent)

            if is_visible_in_ui and include_numbers:
                try:
                    item_token = str(displayed_keys.index(key) + 1)
                except ValueError:
                    item_token = "?."
            elif is_visible_in_ui:
                item_token = "-"
            else:
                item_token = "-"

        status_cell = format_status_cell(status)
        row = f"{item_token:>{item_width}}  " f"{label:<{name_width}}  " f"{status_cell} " f"{depends_on}"
        rows.append(row)

    lines.extend(rows)

    if debug_mode:
        total_count = visible_count + hidden_count + collapsed_count + section_count
        summary = f"{visible_count} visible"
        if collapsed_count:
            summary += f", {collapsed_count} collapsed"
        if hidden_count:
            summary += f", {hidden_count} hidden"
        if section_count:
            summary += f", {section_count} section"
        lines.append("")
        lines.append(f"Found {total_count} items: {summary}")
    else:
        lines.append("")
        if visible_count:
            lines.append(f"Found {visible_count} items you can configure now.")
        if collapsed_count:
            lines.append(f"Found {collapsed_count} items in collapsed sections - open those sections to configure them.")
        if hidden_count:
            lines.append(f"Found {hidden_count} hidden items - enable their dependencies to access them.")
        if section_count:
            lines.append(f"Found {section_count} matching section(s).")

    return "\n".join(lines)

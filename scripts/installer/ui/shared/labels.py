#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Shared label helpers for installer UIs.

Provides consistent display label adjustments across TUI/DUI, e.g.,
runtime-specific renaming for podman environments.
"""

from scripts.installer.configs.constants.installation_item_keys import (
    KEY_INSTALLATION_ITEM_DOCKER_COMPOSE_INSTALL_METHOD,
    KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD,
    KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING,
)


def installation_item_display_label(key: str, base_label: str, runtime_bin: str) -> str:
    """Return a UI label for an installation item adjusted for runtime.

    For podman runtime, some Docker-specific items receive clearer wording.
    Otherwise, return the original label unchanged.
    """
    rb = (runtime_bin or "").lower()
    if not rb.startswith("podman"):
        return base_label

    if key == KEY_INSTALLATION_ITEM_DOCKER_COMPOSE_INSTALL_METHOD:
        return "Fallback Podman Compose Installation Method"
    if key == KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD:
        return "Container Runtime Installation Method (Docker only)"
    if key == KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING:
        return "Install Docker if Missing (Docker only)"

    return base_label


def setting_display_label(store, key: str) -> str:
    """The label to show the user for a setting or menu, never its internal key (unless it has no
    label at all). A menu is named as the menus show it, e.g., "Authentication Settings"."""
    get_item = getattr(store, "get_item", None)
    item = get_item(key) if callable(get_item) else None
    if item is not None and getattr(item, "label", None):
        return item.label
    get_menu_item = getattr(store, "get_menu_item", None)
    menu_item = get_menu_item(key) if callable(get_menu_item) else None
    if menu_item is not None:
        label = getattr(menu_item, "label", None) or key
        return label if label.endswith(" Settings") else f"{label} Settings"
    return key

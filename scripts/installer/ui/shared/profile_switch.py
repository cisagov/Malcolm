#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Switching the run profile, the same way in every interface: ask first (saying what the other
profile is), then list the settings the switch changed (the dependency rules adjust what depends
on the profile, e.g., NetBox mode and the document store)."""

from typing import Any, Dict, List, Optional, Tuple

from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM

# what each run profile is, for the switch confirmation (from the Run Profile question)
PROFILE_DESCRIPTIONS = {
    PROFILE_MALCOLM: "the full Malcolm suite",
    PROFILE_HEDGEHOG: "capture-only",
}


def profile_display_name(profile: Optional[str]) -> str:
    return "Hedgehog" if profile == PROFILE_HEDGEHOG else "Malcolm"


def describe_value(value: Any) -> str:
    """A setting's value for the "changed by the switch" list."""
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None:
        return "(blank)"
    if isinstance(value, (list, tuple)):
        text = ", ".join(str(v) for v in value)
    else:
        text = str(value)
    return text if text else "(blank)"


def profile_switch_question(old_profile: Optional[str], new_profile: str) -> str:
    old_name, new_name = profile_display_name(old_profile), profile_display_name(new_profile)
    return (
        f"Switch the run profile from {old_name} to {new_name}?\n\n"
        f"{new_name} is {PROFILE_DESCRIPTIONS.get(new_profile, new_profile)}. The settings shown will "
        f"change, and some settings may be adjusted to suit {new_name}. You'll see a list of "
        "anything that changes."
    )


def values_before_switch(store) -> Dict[str, Any]:
    return {key: store.get_value(key) for key in store.get_all_config_items()}


def profile_switch_changes(store, before: Dict[str, Any]) -> List[Tuple[str, Any, Any]]:
    """(label, old, new) for each setting the switch changed, other than Run Profile (secrets masked)."""
    changes = []
    for key, old_value in (before or {}).items():
        if key == KEY_CONFIG_ITEM_MALCOLM_PROFILE:
            continue
        new_value = store.get_value(key)
        if new_value != old_value:
            item = store.get_item(key)
            changes.append(
                (item.label if item else key, store.loggable_value(key, old_value), store.loggable_value(key, new_value))
            )
    return sorted(changes, key=lambda change: change[0].lower())


def profile_switch_report(new_profile: str, changes: List[Tuple[str, Any, Any]]) -> str:
    lines = "\n".join(f"{label}: {describe_value(old)} → {describe_value(new)}" for label, old, new in changes)
    return f"Switching to {profile_display_name(new_profile)} changed:\n\n{lines}"


def set_run_profile(store, new_profile: str, ui_mode) -> bool:
    """Switch the run profile from the TUI or DUI: ask first, then say what the switch changed.

    Returns False if the user declined (nothing is changed).
    """
    from scripts.malcolm_common import DialogBackException, DialogCanceledException, InstallerYesOrNo
    from scripts.installer.ui.shared.prompt_utils import show_message

    old_profile = store.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
    if new_profile == old_profile:
        return True
    try:
        if not InstallerYesOrNo(profile_switch_question(old_profile, new_profile), default=False, uiMode=ui_mode):
            return False
    except (DialogBackException, DialogCanceledException):
        return False
    before = values_before_switch(store)
    store.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, new_profile)
    if changes := profile_switch_changes(store, before):
        show_message(profile_switch_report(new_profile, changes), ui_mode)
    return True

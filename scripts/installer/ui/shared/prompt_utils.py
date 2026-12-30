#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Prompt a ConfigItem value consistently across TUI/DUI."""

from enum import Enum
from typing import Optional, Any
from scripts.installer.core.config_item import (
    ConfigItem,
    META_ACTION,
    META_CONFIRM_ENABLE,
    META_CONFIRM_ENTRY,
    META_WRITE_ONLY,
)
from scripts.installer.ui.shared.menu_builder import ValueFormatter
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.core.profile_scope import filter_choices_for_profile

from scripts.malcolm_common import (
    InstallerAskForString,
    InstallerAskForPassword,
    InstallerYesOrNo,
    InstallerChooseOne,
    InstallerDisplayMessage,
    UserInterfaceMode,
    DialogBackException,
    DialogCanceledException,
    UserInputDefaultsBehavior,
)


def _format_current_value_for_preamble(value: Any, config_item: ConfigItem, malcolm_config=None) -> str:
    if config_item.is_password and malcolm_config is not None:
        # as the menus show it: masked, or for a write-only secret, "(set)" / "(not set)"
        return ValueFormatter.format_item_value(malcolm_config, config_item.key, config_item)
    if config_item.is_password and value:
        return "********"
    # Reuse shared scalar formatting so TUI/DUI remain consistent
    return ValueFormatter.format_config_value(config_item.label or "", value)


def confirm_exit_without_saving(ui_mode) -> bool:
    """Asked when Esc or Cancel is pressed at a dialog menu's top level. No is the default (and Esc
    again answers No), so a slip doesn't lose the session's changes."""
    try:
        return bool(
            InstallerYesOrNo(
                "Exit the installer without saving? Changes made in this session will be lost.",
                default=False,
                uiMode=ui_mode,
            )
        )
    except (DialogBackException, DialogCanceledException):
        return False


def show_message(message: str, ui_mode) -> None:
    """Show a message the user needs to read. The text interface's menu clears the screen when it's
    drawn again, so there it waits for Enter (a dialog's message box waits for OK already)."""
    InstallerDisplayMessage(message, uiMode=ui_mode)
    if ui_mode & UserInterfaceMode.InteractionInput:
        try:
            InstallerAskForString("Press Enter to continue", default=None, uiMode=ui_mode)
        except (DialogBackException, DialogCanceledException, EOFError):
            pass


def _offer_action(config_item: ConfigItem, malcolm_config, entry: Any, ui_mode) -> bool:
    """Offer a setting's META_ACTION (e.g., testing a connection) with a value just entered.

    Returns False if the action failed and the user chose not to keep the value.
    """
    action = config_item.metadata.get(META_ACTION)
    if not (action and malcolm_config is not None and callable(action.get("run"))):
        return True
    try:
        if not InstallerYesOrNo(f"{action.get('label', 'Run')} now?", default=True, uiMode=ui_mode):
            return True
        succeeded, message = action["run"](malcolm_config, {config_item.key: entry})
        if succeeded:
            show_message(message, ui_mode)
            return True
        return bool(
            InstallerYesOrNo(f"{message}\n\nKeep the new {config_item.label} anyway?", default=True, uiMode=ui_mode)
        )
    except (DialogBackException, DialogCanceledException):
        return True


def prompt_config_item_value(
    *,
    ui_mode,
    config_item: ConfigItem,
    malcolm_config=None,
    back_label: Optional[str] = None,
    show_preamble: bool = True,
) -> Optional[Any]:
    """Prompt the user for a new value for the given ConfigItem.

    The caller is responsible for applying/validating the returned value.

    Args:
        ui_mode: UserInterfaceMode to use with InstallerAsk* wrappers
        config_item: The ConfigItem to prompt
        back_label: Optional label for the dialog's cancel button (e.g., "Back"): leaves the
            prompt without changing the setting
        show_preamble: Whether to include current value and help text in prompt

    Returns:
        The new value or None if cancelled/backed out
    """
    help_text = config_item.question
    current_value = config_item.get_value()
    default_value = config_item.default_value

    # Build question with optional preamble
    if show_preamble and help_text:
        pre_line = f"{config_item.label} (current: {_format_current_value_for_preamble(current_value, config_item, malcolm_config)})"
        q_line = str(help_text)
        question = f"{pre_line}\n{q_line}"
    else:
        question = config_item.label

    # 1) Choices (single-select)
    choices = config_item.choices
    if choices and malcolm_config is not None:
        selected_profile = malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
        filtered = filter_choices_for_profile(list(choices), config_item, selected_profile)
        if filtered:
            choices = filtered
    if choices:
        display_choices = []
        tag_to_value = {}
        for ch in choices:
            # Preserve original value type in mapping
            orig_value = ch[0] if isinstance(ch, tuple) else ch
            tag = str(orig_value)
            text = ch[1] if isinstance(ch, tuple) and len(ch) > 1 else str(orig_value)
            selected = (orig_value == current_value) or (
                isinstance(current_value, Enum) and orig_value == current_value.value
            )
            # Avoid noisy duplicate like "no        no" in both TUI and DUI
            if str(text).strip() == str(tag).strip():
                item_text = ""
            else:
                item_text = str(text)
            display_choices.append((str(tag), item_text, bool(selected)))
            tag_to_value[str(tag)] = orig_value

        # Build prompt text and optional preamble consistently across UIs
        preamble = (
            f"{config_item.label} (current: " f"{_format_current_value_for_preamble(current_value, config_item, malcolm_config)})"
        )
        if ui_mode & UserInterfaceMode.InteractionInput:
            if show_preamble:
                print(preamble)
            prompt_text = "Enter choice number"
        else:
            # Dialog mode: prefer concise preamble instead of long question
            prompt_text = preamble if show_preamble else (config_item.label or "Choose one")

        try:
            selected = InstallerChooseOne(
                prompt_text,
                choices=display_choices,
                uiMode=ui_mode,
                cancelLabel=back_label,
                selectOnEnter=True,  # in dialog, Enter picks the highlighted choice
            )
        except (DialogBackException, DialogCanceledException):
            return None

        # Map string tag back to original type (bool/enum/string)
        return tag_to_value.get(str(selected), selected)

    # 2) Boolean (turning on a setting with META_CONFIRM_ENABLE asks again first, when it has
    #    something to warn about)
    if isinstance(default_value, bool):
        try:
            answer = InstallerYesOrNo(question, default=bool(current_value), uiMode=ui_mode)
            if answer and not current_value and callable(confirm := config_item.metadata.get(META_CONFIRM_ENABLE)):
                if (message := confirm(malcolm_config)) and not InstallerYesOrNo(
                    message, default=False, uiMode=ui_mode
                ):
                    return None
            return answer
        except (DialogBackException, DialogCanceledException):
            return None

    # 3) Password: the entry is masked, so the current value can't be shown for editing, and
    #    pressing Enter through the screen must not wipe a stored secret. A blank entry keeps the
    #    current value, unless the setting accepts a blank value (e.g., no encryption password) and
    #    the user confirms clearing it. Without interaction the prompt returns the current value.
    #    A write-only setting (only a hash is stored) has no current value to show: its value is a
    #    new one to store, and blank keeps what's stored. A new value is typed twice when the
    #    setting asks for confirmation.
    if config_item.is_password:
        current_text = str(current_value or "")
        write_only = bool(config_item.metadata.get(META_WRITE_ONLY))
        if write_only:
            stored = bool(malcolm_config is not None and malcolm_config.is_secret_stored(config_item.key))
            if current_text:
                question = f"{question}\n(a new value is ready to save; leave blank to keep it)"
            elif stored:
                question = f"{question}\n(one is set; leave blank to keep it)"
            else:
                question = f"{question}\n(none is set yet)"
        elif current_text:
            question = f"{question}\n(press Enter to keep the current value)"
        try:
            entry = InstallerAskForPassword(question, default=current_text, uiMode=ui_mode, cancelLabel=back_label)
        except (DialogBackException, DialogCanceledException):
            return None
        if entry:
            if config_item.metadata.get(META_CONFIRM_ENTRY) and (entry != current_text):
                try:
                    again = InstallerAskForPassword(
                        f"{config_item.label} (again)", default=entry, uiMode=ui_mode, cancelLabel=back_label
                    )
                except (DialogBackException, DialogCanceledException):
                    return None
                if again != entry:
                    show_message(f"The two entries for {config_item.label} didn't match, so it wasn't changed.", ui_mode)
                    return None
            if (entry != current_text) and not _offer_action(config_item, malcolm_config, entry, ui_mode):
                return None
            return entry
        if write_only or not current_text:
            return "" if (config_item.accept_blank and not write_only and not current_text) else None
        if config_item.accept_blank:
            try:
                if InstallerYesOrNo(
                    f"You left {config_item.label} blank.",
                    default=False,
                    uiMode=ui_mode,
                    yesLabel="Clear it",
                    noLabel="Keep it",
                ):
                    return ""
            except (DialogBackException, DialogCanceledException):
                pass
        return None

    # 4) String/Numeric/List with validation loop for ints
    while True:
        if isinstance(default_value, list) or isinstance(current_value, list):
            default_str = ",".join([str(x) for x in (current_value or [])])
        else:
            default_str = str(current_value or "")

        # The text interface asks for a setting that accepts a blank value without a default, so
        #   that a blank answer can clear it. Pressing Enter alone must not clear a value without
        #   asking, though: a blank answer then asks whether to clear it or keep it (keep by default).
        asks_to_clear = bool(config_item.accept_blank and (ui_mode & UserInterfaceMode.InteractionInput) and default_str)
        try:
            entry = InstallerAskForString(
                f"{question}\n(press Enter to keep the current value)" if asks_to_clear else question,
                default=(
                    None
                    if (config_item.accept_blank and (ui_mode & UserInterfaceMode.InteractionInput))
                    else default_str
                ),
                defaultBehavior=(
                    UserInputDefaultsBehavior.DefaultsPrompt
                    if (config_item.accept_blank and (ui_mode & UserInterfaceMode.InteractionInput))
                    else UserInputDefaultsBehavior.DefaultsPrompt | UserInputDefaultsBehavior.DefaultsAccept
                ),
                uiMode=ui_mode,
                cancelLabel=back_label,
            )
        except (DialogBackException, DialogCanceledException):
            return None

        if entry in (None, ""):
            if entry == "" and asks_to_clear:
                try:
                    if not InstallerYesOrNo(
                        f"You left {config_item.label} blank.",
                        default=False,
                        uiMode=ui_mode,
                        yesLabel="Clear it",
                        noLabel="Keep it",
                    ):
                        return None
                except (DialogBackException, DialogCanceledException):
                    return None
            return entry if config_item.accept_blank else None

        if isinstance(default_value, list) or isinstance(current_value, list):
            parts = [p.strip() for p in entry.split(",")] if entry else []
            return [p for p in parts if p]
        # Determine numeric expectation from default/current value or widget hint
        try:
            from scripts.malcolm_constants import WidgetType

            is_number_widget = config_item.widget_type == WidgetType.NUMBER
        except Exception:
            is_number_widget = False

        if isinstance(default_value, int) or isinstance(current_value, int) or is_number_widget:
            try:
                return int(entry)
            except Exception:
                InstallerDisplayMessage("Invalid integer. Please enter a valid number.", uiMode=ui_mode)
                # loop again
                continue

        return entry

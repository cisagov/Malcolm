#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025 Battelle Energy Alliance, LLC.  All rights reserved.

from typing import TYPE_CHECKING, Any, Callable, Optional
import threading
import tkinter as tk
import customtkinter

from scripts.malcolm_constants import WidgetType
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.core.profile_scope import filter_choices_for_profile
from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.ui.shared.labels import setting_display_label
from scripts.installer.ui.gui.components.validation_state import (
    show_validation_error,
    clear_validation_error,
)
from scripts.installer.ui.gui.components.styles import LAYOUT_FRAME
from scripts.installer.ui.gui.components.tooltip import add_tooltip, remove_tooltip
from scripts.installer.ui.gui.model_binding import (
    observe_visibility_while_alive,
    observe_while_alive,
    widget_alive,
)
from scripts.installer.ui.gui.value_format import (
    UNCHANGED,
    choice_pairs,
    display_for_value,
    entry_text_matches,
    format_entry_text,
    parse_number_text,
    validation_message,
)
from scripts.installer.utils.exceptions import ConfigValueValidationError

from scripts.installer.core.config_item import META_ACTION, META_CONFIRM_ENABLE, META_CONFIRM_ENTRY, META_WRITE_ONLY

if TYPE_CHECKING:
    from scripts.installer.core.malcolm_config import MalcolmConfig
    from scripts.installer.core.config_item import ConfigItem


def _handle_set_value(widget, error_label, key, value, malcolm_config):
    """Handle setting a configuration value with inline error display.

    Args:
        widget: Input widget to mark with error state
        error_label: Label widget to display error message
        key: Configuration item key
        value: New value to set
        malcolm_config: MalcolmConfig instance

    Returns:
        True if value was set successfully, False otherwise
    """
    import traceback

    # setting a value can rebuild the window (switching the run profile does), destroying this
    # widget before set_value returns; only touch the error display if it's still there
    try:
        malcolm_config.set_value(key, value)
    except (ConfigValueValidationError, ValueError, TypeError) as e:
        # Expected validation errors - show inline error
        InstallerLogger.debug(f"Rejected {key}={malcolm_config.loggable_value(key, value)!r}: {e}")
        if widget_alive(widget):
            show_validation_error(widget, error_label, validation_message(e))
        return False
    except Exception as e:
        # Unexpected error - log with traceback for debugging
        InstallerLogger.error(f"Unexpected error setting {key} to {malcolm_config.loggable_value(key, value)}: {e}")
        InstallerLogger.error(traceback.format_exc())
        if widget_alive(widget):
            show_validation_error(widget, error_label, f"Error: {e}")
        return False
    if widget_alive(widget):
        clear_validation_error(widget, error_label)
        # the setting was highlighted by Save's check (red borders on the whole setting); it's fixed
        #   now, so that goes too, without waiting for the next Save
        if callable(on_fixed := getattr(widget, "_installer_on_fixed", None)):
            widget._installer_on_fixed = None
            on_fixed()
    return True


# how often the UI checks whether a setting's action (e.g., a connection test) has finished
_ACTION_POLL_MS = 100

# how long typing has to pause before an entry's text is committed to the model
_COMMIT_DELAY_MS = 800


def _bind_entry_commit(entry, var, commit, updating):
    """Commit an entry's text to the model when typing pauses, and right away on focus-out or Enter.

    commit(final) does the work and returns True once the text is settled (set, or deliberately
    left alone); final is True for focus-out/Enter. Text that hasn't changed since it was last
    settled isn't committed again. Returns the immediate-commit function (also kept on the entry as
    _installer_commit, for tests and for callers like the Browse button).
    """
    state = {"pending": None, "dirty": False}

    def cancel_pending():
        if state["pending"]:
            try:
                entry.after_cancel(state["pending"])
            except tk.TclError:
                pass
            state["pending"] = None

    def run(final):
        if state["dirty"] and commit(final):
            state["dirty"] = False

    def on_pause():
        state["pending"] = None
        if widget_alive(entry):  # the tabs may have been rebuilt since the timer was set
            run(False)

    def on_write(*_args):
        if updating[0]:
            return
        state["dirty"] = True
        cancel_pending()
        state["pending"] = entry.after(_COMMIT_DELAY_MS, on_pause)

    def commit_now(_event=None):
        cancel_pending()
        run(True)

    var.trace_add("write", on_write)
    entry.bind("<FocusOut>", commit_now)
    entry.bind("<Return>", commit_now)
    entry._installer_commit = commit_now
    return commit_now


def _write_entry_text(var, text, updating):
    """Set an entry's text from the model without it counting as user typing."""
    updating[0] = True
    try:
        var.set(text)
    finally:
        updating[0] = False


def _bind_model_updates(malcolm_config, key, var, updating, widget, error_label=None):
    """Show model changes in the entry, unless its text already means the new value.

    With error_label, an error about text the user typed (one the model refused) doesn't outlive it:
    it's cleared when the model's value is shown instead, whether the model changed (e.g., by a
    rule) or the setting stopped applying (the entry is disabled, so its text goes back to the
    model's value, which a rule may have set to the value it already had, with no change to show).
    """

    def clear_error():
        # only an error the entry shows itself: Save's check outlines the setting separately
        if error_label is not None and widget_alive(widget) and error_label.cget("text"):
            clear_validation_error(widget, error_label)

    def update_from_model(_value):
        current = malcolm_config.get_value(key)
        if not entry_text_matches(var.get(), current):
            _write_entry_text(var, format_entry_text(current), updating)
        clear_error()

    def on_visibility_change(_value):
        if malcolm_config.is_item_visible(key):
            return
        current = malcolm_config.get_value(key)
        if not entry_text_matches(var.get(), current):
            _write_entry_text(var, format_entry_text(current), updating)
        clear_error()

    observe_while_alive(malcolm_config, key, widget, update_from_model)
    if error_label is not None and hasattr(malcolm_config, "observe_visibility"):
        observe_visibility_while_alive(malcolm_config, key, widget, on_visibility_change)


def _setup_visibility_observer(widget, key, malcolm_config):
    """Set up observer to handle widget visibility changes with tooltips.

    Args:
        widget: The input widget to enable/disable
        key: Configuration item key
        malcolm_config: MalcolmConfig instance
    """

    def on_visibility_change(_):
        """Update widget state and tooltip based on visibility."""
        visible = malcolm_config.is_item_visible(key)

        if visible:
            # Enable widget and remove tooltip
            if hasattr(widget, "configure"):
                try:
                    widget.configure(state="normal")
                except ValueError:
                    pass  # Widget doesn't support state
            remove_tooltip(widget)
        else:
            # Disable widget and add tooltip explaining why
            if hasattr(widget, "configure"):
                try:
                    widget.configure(state="disabled")
                except ValueError:
                    pass  # Widget doesn't support state

            # Tooltip explaining the disabled state, when the store surfaces dep info.
            get_dep_info = getattr(malcolm_config, "get_dependency_info", None)
            if callable(get_dep_info):
                dep_info = get_dep_info(key)
                if dep_info.get("has_visibility_rule"):
                    depends_on = dep_info.get("visibility_depends_on")
                    depends_keys = depends_on if isinstance(depends_on, list) else [depends_on]
                    # the settings' labels, as the user sees them, not their internal keys
                    labels = list(dict.fromkeys(setting_display_label(malcolm_config, k) for k in depends_keys if k))
                    add_tooltip(widget, f"Disabled: depends on {', '.join(labels)}")

    if hasattr(malcolm_config, 'observe_visibility'):
        observe_visibility_while_alive(malcolm_config, key, widget, on_visibility_change)
        on_visibility_change(None)


def create_config_item_widget(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    label_override: Optional[str] = None,
    accent_colors: Optional[dict] = None,
    confirm_change: Optional[Callable[[Any, Any], bool]] = None,
) -> Optional[customtkinter.CTkFrame]:
    """Factory function to create appropriate widget for a ConfigItem.

    Creates a container frame with label and input widget, with reactive
    two-way binding to MalcolmConfig.

    Args:
        parent: Parent CTk widget
        key: ConfigItem key
        item: ConfigItem instance
        malcolm_config: MalcolmConfig instance (or InstallContext for installation items)
        label_override: Optional label to use instead of item.label
        accent_colors: Optional dict with 'primary', 'hover', 'text' color keys
        confirm_change: Optional callback(old_value, new_value) -> bool, asked before a dropdown
                        choice is set; returning False puts the dropdown back (SELECT only)

    Returns:
        Container frame with label and widget, or None if widget type unsupported
    """
    if not item.widget_type:
        return None

    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)
    container.grid_columnconfigure(0, weight=0)
    container.grid_columnconfigure(1, weight=1)

    label_text = label_override if label_override else item.label
    label = customtkinter.CTkLabel(
        container,
        text=label_text,
        anchor="w",
        width=240
    )
    label.grid(row=0, column=0, sticky="w", padx=(0, 12), pady=2)
    # every setting's help text is a tooltip on its label (read when shown, since some questions
    # are computed); the input widget's own tooltip is kept for why it's disabled
    if item.question:
        add_tooltip(label, lambda: item.question)
    container._label = label

    widget_frame = customtkinter.CTkFrame(container, **LAYOUT_FRAME)
    widget_frame.grid(row=0, column=1, sticky="ew", pady=2)

    input_widget = None
    if item.widget_type == WidgetType.CHECKBOX:
        input_widget = _create_checkbox(widget_frame, key, item, malcolm_config, accent_colors)
    elif item.widget_type == WidgetType.TEXT:
        input_widget = _create_entry(widget_frame, key, item, malcolm_config, is_password=False)
    elif item.widget_type == WidgetType.PASSWORD:
        if any(item.metadata.get(meta) for meta in (META_CONFIRM_ENTRY, META_WRITE_ONLY, META_ACTION)):
            input_widget = _create_password_entry(widget_frame, key, item, malcolm_config)
        else:
            input_widget = _create_entry(widget_frame, key, item, malcolm_config, is_password=True)
    elif item.widget_type == WidgetType.SELECT:
        input_widget = _create_dropdown(widget_frame, key, item, malcolm_config, accent_colors, confirm_change)
    elif item.widget_type == WidgetType.RADIO:
        input_widget = _create_radio_group(widget_frame, key, item, malcolm_config, accent_colors)
    elif item.widget_type == WidgetType.NUMBER:
        input_widget = _create_number_entry(widget_frame, key, item, malcolm_config)
    elif item.widget_type == WidgetType.DIRECTORY:
        input_widget = _create_directory_entry(widget_frame, key, item, malcolm_config, accent_colors)
    else:
        return None

    # Store reference to the actual input widget on the outer container for focus/validation
    if input_widget:
        container._input_widget = input_widget

    return container


def _create_checkbox(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    accent_colors: Optional[dict] = None,
):
    """Create checkbox widget with two-way binding and inline error display."""
    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)

    var = customtkinter.BooleanVar(value=bool(item.get_value()))
    _updating = [False]  # Guard flag to prevent observer loops

    checkbox_kwargs = {"text": "", "variable": var}
    if accent_colors:
        checkbox_kwargs["fg_color"] = accent_colors.get("primary")
        checkbox_kwargs["hover_color"] = accent_colors.get("hover")
        checkbox_kwargs["checkmark_color"] = accent_colors.get("text")

    checkbox = customtkinter.CTkCheckBox(container, **checkbox_kwargs)
    checkbox.grid(row=0, column=0, sticky="w")

    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()

    def confirmed(turning_on: bool) -> bool:
        """Turning on a setting with META_CONFIRM_ENABLE asks first, when it has something to warn about."""
        confirm = item.metadata.get(META_CONFIRM_ENABLE)
        if not (turning_on and callable(confirm)):
            return True
        message = confirm(malcolm_config)
        if not message:
            return True
        from scripts.installer.ui.gui.components.dialog import show_confirmation_dialog

        return bool(
            show_confirmation_dialog(
                checkbox.winfo_toplevel(),
                message,
                title=item.label,
                width=520,
                height=240,
                ok_text="Yes",
                cancel_text="No",
                accent_colors=accent_colors,
            )
        )

    def on_change():
        if _updating[0]:
            return
        if not confirmed(bool(var.get())):
            _updating[0] = True
            var.set(False)
            _updating[0] = False
            return
        _handle_set_value(checkbox, error_label, key, var.get(), malcolm_config)

    checkbox.configure(command=on_change)
    checkbox._installer_confirmed = confirmed  # for tests

    # Only register observer if config object supports it (MalcolmConfig has observe, InstallContext doesn't)
    if hasattr(malcolm_config, 'observe'):
        def update_from_model(value):
            _updating[0] = True
            var.set(bool(malcolm_config.get_value(key)))
            _updating[0] = False

        observe_while_alive(malcolm_config, key, checkbox, update_from_model)

    # Set up visibility observer with tooltips for disabled state
    _setup_visibility_observer(checkbox, key, malcolm_config)

    container.pack(anchor="w")

    return checkbox


def _create_entry(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    is_password: bool = False
):
    """Create text entry widget with two-way binding and inline error display."""
    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)

    var = customtkinter.StringVar(value=format_entry_text(item.get_value()))
    _updating = [False]  # Guard flag to prevent observer loops

    entry = customtkinter.CTkEntry(
        container,
        textvariable=var,
        show="*" if is_password else "",
        width=300
    )
    entry.grid(row=0, column=0, sticky="ew")
    container.grid_columnconfigure(0, weight=1)

    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()

    entry._installer_error_label = error_label

    def commit(_final):
        # list items take comma-separated text (ListOfStringsConfigItem converts it)
        return _handle_set_value(entry, error_label, key, var.get(), malcolm_config)

    _bind_entry_commit(entry, var, commit, _updating)
    _bind_model_updates(malcolm_config, key, var, _updating, entry, error_label)

    # Set up visibility observer with tooltips for disabled state
    _setup_visibility_observer(entry, key, malcolm_config)

    container.pack(fill="x", expand=True)

    return entry


def _password_status_text(
    malcolm_config: "MalcolmConfig", key: str, value: Any, write_only: bool, confirm: bool
) -> str:
    """The note under a password entry: for a write-only secret, whether one is stored or a new
    one is ready; with confirmation, that a new value goes in both boxes."""
    parts = []
    if write_only:
        if value:
            parts.append("A new one will be saved.")
        elif malcolm_config.is_secret_stored(key):
            parts.append("One is set; leave these blank to keep it.")
        else:
            parts.append("None is set yet.")
    if confirm:
        parts.append("Type a new value in both boxes.")
    return " ".join(parts)


def _create_password_entry(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
):
    """Masked entry for a secret, with a second entry to confirm a new value (META_CONFIRM_ENTRY)
    and, for a write-only secret (META_WRITE_ONLY), a note saying whether one is stored.

    The value is only set once both entries match. A write-only secret's entries start blank, since
    what's stored can't be shown; leaving them blank keeps it. Otherwise both entries start with the
    current value, and clearing both sets a blank value (where the setting accepts one).
    """
    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)
    container.grid_columnconfigure(0, weight=1)
    write_only = bool(item.metadata.get(META_WRITE_ONLY))
    confirm = bool(item.metadata.get(META_CONFIRM_ENTRY))

    initial = format_entry_text(item.get_value())
    var = customtkinter.StringVar(value=initial)
    confirm_var = customtkinter.StringVar(value=initial)
    _updating = [False]

    entry = customtkinter.CTkEntry(container, textvariable=var, show="*", width=300)
    entry.grid(row=0, column=0, sticky="ew")

    confirm_entry = None
    row = 1
    if confirm:
        confirm_entry = customtkinter.CTkEntry(container, textvariable=confirm_var, show="*", width=300)
        confirm_entry.grid(row=row, column=0, sticky="ew", pady=(4, 0))
        row += 1

    status_label = customtkinter.CTkLabel(
        container,
        text=_password_status_text(malcolm_config, key, item.get_value(), write_only, confirm),
        font=("", 10),
        anchor="w",
    )
    status_label.grid(row=row, column=0, sticky="w", padx=(5, 0))
    row += 1

    error_label = customtkinter.CTkLabel(container, text="", font=("", 10), anchor="w")
    error_label.grid(row=row, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()
    entry._installer_error_label = error_label
    row += 1

    # an action offered with the setting (e.g., testing a connection), run off the UI thread
    action = item.metadata.get(META_ACTION)
    if action and callable(action.get("run")):
        result_label = customtkinter.CTkLabel(container, text="", font=("", 10), anchor="w", justify="left")

        def show_result(text):
            if widget_alive(result_label):
                result_label.configure(text=text)

        def run_action():
            # what's typed counts once both entries agree
            for widget in (entry, confirm_entry):
                if widget is not None and hasattr(widget, "_installer_commit"):
                    widget._installer_commit()
            show_result("Testing…")

            # the worker thread only runs the test: Tk isn't thread-safe (and calling it from
            #   another thread fails outright when the main loop isn't running), so the UI thread
            #   polls for the result and shows it
            outcome = {}

            def work():
                try:
                    _succeeded, outcome["message"] = action["run"](malcolm_config, None)
                except Exception as e:
                    outcome["message"] = f"Error: {e}"

            def poll():
                if "message" in outcome:
                    show_result(outcome["message"])
                elif widget_alive(result_label):
                    result_label.after(_ACTION_POLL_MS, poll)

            threading.Thread(target=work, daemon=True).start()
            result_label.after(_ACTION_POLL_MS, poll)

        action_button = customtkinter.CTkButton(
            container, text=action.get("label", "Run"), width=140, command=run_action
        )
        action_button.grid(row=row, column=0, sticky="w", pady=(4, 0))
        result_label.grid(row=row + 1, column=0, sticky="w", padx=(5, 0))
        entry._installer_action_button = action_button  # for tests
        entry._installer_action_result = result_label
        _setup_visibility_observer(action_button, key, malcolm_config)
    entry._installer_confirm_entry = confirm_entry  # for tests
    entry._installer_status_label = status_label

    def pending_problem():
        """For Save: what's typed but can't be saved yet (None if nothing), after committing it."""
        for widget in (entry, confirm_entry):
            if widget is not None and hasattr(widget, "_installer_commit"):
                widget._installer_commit()
        if confirm and (confirm_var.get() != var.get()):
            if widget_alive(entry):
                show_validation_error(entry, error_label, "The two entries don't match")
            return "the two entries don't match, so the new value isn't set"
        return None

    entry._installer_pending_problem = pending_problem

    def update_status():
        if widget_alive(status_label):
            status_label.configure(
                text=_password_status_text(malcolm_config, key, malcolm_config.get_value(key), write_only, confirm)
            )

    def make_commit(from_confirm):
        def commit(final):
            text = var.get()
            if confirm and (confirm_var.get() != text):
                # a mismatch is only pointed out when leaving the second entry (or pressing Enter
                #   in it), not while typing or when moving from the first entry to the second
                if from_confirm and final and widget_alive(entry):
                    show_validation_error(entry, error_label, "The two entries don't match")
                return False
            ok = _handle_set_value(entry, error_label, key, text, malcolm_config)
            update_status()
            return ok

        return commit

    _bind_entry_commit(entry, var, make_commit(False), _updating)
    if confirm_entry is not None:
        _bind_entry_commit(confirm_entry, confirm_var, make_commit(True), _updating)

        # a change in the first entry has to be typed again in the second
        def on_main_typed(*_args):
            if not _updating[0]:
                _write_entry_text(confirm_var, "", _updating)

        var.trace_add("write", on_main_typed)

    def update_from_model(_value):
        current = malcolm_config.get_value(key)
        if not entry_text_matches(var.get(), current):
            text = format_entry_text(current)
            _write_entry_text(var, text, _updating)
            _write_entry_text(confirm_var, text, _updating)
        update_status()

    observe_while_alive(malcolm_config, key, entry, update_from_model)

    _setup_visibility_observer(entry, key, malcolm_config)
    if confirm_entry is not None:
        _setup_visibility_observer(confirm_entry, key, malcolm_config)

    container.pack(fill="x", expand=True)
    return entry


def _create_dropdown(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    accent_colors: Optional[dict] = None,
    confirm_change: Optional[Callable[[Any, Any], bool]] = None,
):
    """Create dropdown widget with two-way binding and inline error display.

    With confirm_change, a new choice is only set once confirm_change(old, new) returns True;
    otherwise the dropdown goes back to the current value.
    """
    if not item.choices:
        return

    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)

    selected_profile = malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
    choices = filter_choices_for_profile(list(item.choices), item, selected_profile)
    if not choices:
        choices = list(item.choices)

    pairs = choice_pairs(choices)
    values = [display for display, _ in pairs]
    value_map = {display: value for display, value in pairs}
    # blank when the current value isn't one of the choices (nothing picked yet), rather than
    # showing the first choice when the model doesn't hold it
    initial_display = display_for_value(pairs, item.get_value())

    var = customtkinter.StringVar(value=initial_display)
    _updating = [False]  # Guard flag to prevent observer loops

    # Apply accent colors if provided
    dropdown_kwargs = {"values": values, "variable": var, "width": 300}
    if accent_colors:
        dropdown_kwargs["fg_color"] = accent_colors.get("primary")
        dropdown_kwargs["button_color"] = accent_colors.get("primary")
        dropdown_kwargs["button_hover_color"] = accent_colors.get("hover")
        dropdown_kwargs["text_color"] = accent_colors.get("text")
        dropdown_kwargs["dropdown_fg_color"] = accent_colors.get("primary")
        dropdown_kwargs["dropdown_hover_color"] = accent_colors.get("hover")
        dropdown_kwargs["dropdown_text_color"] = accent_colors.get("text")

    dropdown = customtkinter.CTkOptionMenu(container, **dropdown_kwargs)
    dropdown.grid(row=0, column=0, sticky="ew")
    container.grid_columnconfigure(0, weight=1)

    # Error label below dropdown
    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()  # Hidden by default

    def show_model_value():
        display = display_for_value(pairs, malcolm_config.get_value(key))
        _updating[0] = True
        try:
            var.set(display)
            dropdown.set(display)
        finally:
            _updating[0] = False

    def on_change(selected_display):
        if _updating[0]:
            return
        internal_value = value_map.get(selected_display)
        current_value = malcolm_config.get_value(key)
        if confirm_change and (internal_value != current_value) and not confirm_change(current_value, internal_value):
            show_model_value()
            return
        _handle_set_value(dropdown, error_label, key, internal_value, malcolm_config)

    dropdown.configure(command=on_change)
    dropdown._installer_select = on_change  # for tests: choose an option as the user would

    # Only register observer if config object supports it
    if hasattr(malcolm_config, 'observe'):
        def update_from_model(value):
            display = display_for_value(pairs, malcolm_config.get_value(key))
            if var.get() == display:
                return
            _updating[0] = True
            try:
                var.set(display)
                dropdown.set(display)
            finally:
                _updating[0] = False

        observe_while_alive(malcolm_config, key, dropdown, update_from_model)

    # Set up visibility observer with tooltips for disabled state
    _setup_visibility_observer(dropdown, key, malcolm_config)

    container.pack(fill="x", expand=True)

    return dropdown


def _create_radio_group(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    accent_colors: Optional[dict] = None,
):
    """Create radio button group with two-way binding and inline error display."""
    choices = item.choices
    if not choices and isinstance(item.default_value, bool):
        choices = [(True, "Yes"), (False, "No")]

    if not choices:
        return

    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)

    value_map = {}
    var = customtkinter.StringVar(value=str(item.get_value()))
    _updating = [False]  # Guard flag to prevent observer loops

    # Radio buttons container
    radio_container = customtkinter.CTkFrame(container, **LAYOUT_FRAME)
    radio_container.grid(row=0, column=0, sticky="w")

    # Store all radio buttons for visibility control
    radio_buttons = []

    def on_change():
        if _updating[0]:
            return
        selected_key = var.get()
        new_value = value_map.get(selected_key, selected_key)
        _handle_set_value(radio_buttons[0] if radio_buttons else None, error_label, key, new_value, malcolm_config)

    for choice in choices:
        if isinstance(choice, tuple) and len(choice) >= 2:
            raw_value, label = choice[0], choice[1]
        else:
            raw_value, label = choice, str(choice)
        value_map[str(raw_value)] = raw_value

        # Apply accent colors if provided
        radio_kwargs = {
            "text": str(label),
            "variable": var,
            "value": str(raw_value),
            "command": on_change,
        }
        if accent_colors:
            radio_kwargs["fg_color"] = accent_colors.get("primary")
            radio_kwargs["hover_color"] = accent_colors.get("hover")

        radio = customtkinter.CTkRadioButton(radio_container, **radio_kwargs)
        radio.pack(side="left", padx=(0, 12))
        radio_buttons.append(radio)

    # Error label below radio group
    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()  # Hidden by default

    if hasattr(malcolm_config, 'observe'):
        def update_from_model(value):
            _updating[0] = True
            var.set(str(malcolm_config.get_value(key)))
            _updating[0] = False

        observe_while_alive(malcolm_config, key, container, update_from_model)

    # Set up visibility observer for entire radio group
    if radio_buttons:
        def on_visibility_change(_):
            """Update state and tooltip for entire radio group."""
            visible = malcolm_config.is_item_visible(key)

            for radio in radio_buttons:
                if visible:
                    # Enable all radio buttons
                    radio.configure(state="normal")
                else:
                    # Disable all radio buttons
                    radio.configure(state="disabled")

            # Tooltip only on first radio button (logical group indicator)
            first_radio = radio_buttons[0]
            if visible:
                remove_tooltip(first_radio)
            else:
                # Get dependency info to explain why disabled
                dep_info = malcolm_config.get_dependency_info(key)
                if dep_info.get("has_visibility_rule"):
                    depends_on = dep_info.get("visibility_depends_on")
                    if isinstance(depends_on, list):
                        depends_str = ", ".join(depends_on)
                    else:
                        depends_str = str(depends_on)

                    tooltip_text = f"Disabled: depends on {depends_str}"
                    add_tooltip(first_radio, tooltip_text)

        if hasattr(malcolm_config, 'observe_visibility'):
            observe_visibility_while_alive(malcolm_config, key, container, on_visibility_change)
            on_visibility_change(None)

    container.pack(anchor="w")

    # Return first radio button for focus
    return radio_buttons[0] if radio_buttons else None


def _create_number_entry(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig"
):
    """Create number entry widget with validation and inline error display."""
    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)

    var = customtkinter.StringVar(value=format_entry_text(item.get_value()))
    _updating = [False]  # Guard flag to prevent observer loops

    entry = customtkinter.CTkEntry(
        container,
        textvariable=var,
        width=150
    )
    entry.grid(row=0, column=0, sticky="w")

    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()

    entry._installer_error_label = error_label

    def commit(final):
        value, error = parse_number_text(var.get(), getattr(item, "accept_blank", False))
        if error:
            show_validation_error(entry, error_label, error)
            return False
        if value is UNCHANGED:
            # blank on an item that needs a value: leave the model alone while they're still
            # typing, and put the current value back once they leave the field
            if final:
                _write_entry_text(var, format_entry_text(malcolm_config.get_value(key)), _updating)
                clear_validation_error(entry, error_label)
                return True
            return False
        return _handle_set_value(entry, error_label, key, value, malcolm_config)

    _bind_entry_commit(entry, var, commit, _updating)
    _bind_model_updates(malcolm_config, key, var, _updating, entry, error_label)

    # Set up visibility observer with tooltips for disabled state
    _setup_visibility_observer(entry, key, malcolm_config)

    container.pack(anchor="w")

    return entry


def _create_directory_entry(
    parent: customtkinter.CTkFrame,
    key: str,
    item: "ConfigItem",
    malcolm_config: "MalcolmConfig",
    accent_colors: Optional[dict] = None,
):
    """Create directory entry widget with browse button and inline error display."""
    import os
    from tkinter import filedialog

    container = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)
    container.grid_columnconfigure(0, weight=1)

    var = customtkinter.StringVar(value=format_entry_text(item.get_value()))
    _updating = [False]  # Guard flag to prevent observer loops

    # Entry and browse button row
    input_frame = customtkinter.CTkFrame(container, **LAYOUT_FRAME)
    input_frame.grid(row=0, column=0, sticky="ew")
    input_frame.grid_columnconfigure(0, weight=1)

    entry = customtkinter.CTkEntry(
        input_frame,
        textvariable=var,
        width=300
    )
    entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))

    button_kwargs = {"text": "Browse", "width": 80}
    if accent_colors:
        button_kwargs["fg_color"] = accent_colors.get("primary")
        button_kwargs["hover_color"] = accent_colors.get("hover")
        button_kwargs["text_color"] = accent_colors.get("text")

    browse_button = customtkinter.CTkButton(input_frame, **button_kwargs)
    browse_button.grid(row=0, column=1, sticky="e")

    error_label = customtkinter.CTkLabel(
        container,
        text="",
        font=("", 10),
        anchor="w"
    )
    error_label.grid(row=1, column=0, sticky="w", padx=(5, 0))
    error_label.grid_remove()

    def commit(_final):
        return _handle_set_value(entry, error_label, key, var.get(), malcolm_config)

    commit_now = _bind_entry_commit(entry, var, commit, _updating)

    def browse_for_directory():
        initial_dir = var.get().strip()
        if not initial_dir or not os.path.exists(initial_dir):
            initial_dir = os.path.expanduser("~")
        selected = filedialog.askdirectory(initialdir=initial_dir)
        if selected:
            var.set(selected)
            commit_now()

    browse_button.configure(command=browse_for_directory)

    _bind_model_updates(malcolm_config, key, var, _updating, entry, error_label)

    # Set up visibility observer with tooltips for disabled state
    _setup_visibility_observer(entry, key, malcolm_config)

    container.pack(fill="x", expand=True)

    return entry

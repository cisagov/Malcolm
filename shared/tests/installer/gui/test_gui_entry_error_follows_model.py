#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""An entry's error about what was typed doesn't outlive that text.

Typing something the model refuses shows an error beside the entry. That error used to stay when the
model's value replaced the typed text, so a valid value showed with an old error, and when the
setting stopped applying, the disabled entry kept the refused text and its error. Now the error
goes when the entry shows the model's value instead, and a setting that stops applying shows the
model's value.
"""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig

PORT = "syslogTcpPort"
OPEN_PORTS = "openPortsSelection"


def _entry(root, cfg, key):
    """The setting's CTkEntry, in a window that's showing."""
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    window = customtkinter.CTkToplevel(root)
    frame = customtkinter.CTkFrame(window)
    frame.pack()
    container = create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    container.pack()  # the caller places it
    root.update()
    return container._input_widget


def _type(root, entry, text):
    entry.delete(0, "end")
    entry.insert(0, text)
    entry._installer_commit()
    root.update_idletasks()


def _error_showing(entry):
    label = entry._installer_error_label
    return bool(label.cget("text")) and label.winfo_manager() == "grid"


def _port_config():
    cfg = MalcolmConfig()
    cfg.set_value(OPEN_PORTS, "customize")  # the syslog ports apply
    return cfg


def test_error_goes_when_the_model_changes(root):
    cfg = _port_config()
    entry = _entry(root, cfg, PORT)
    _type(root, entry, "abc")
    assert _error_showing(entry)
    assert cfg.get_value(PORT) == 0

    cfg.set_value(PORT, 514)  # e.g., by a rule
    root.update_idletasks()
    assert entry.get() == "514"
    assert not _error_showing(entry)


def test_setting_that_stops_applying_shows_the_models_value(root):
    cfg = _port_config()
    entry = _entry(root, cfg, PORT)
    _type(root, entry, "abc")
    assert _error_showing(entry)

    # the rule sets the port to the value it already has, so the model doesn't change
    cfg.set_value(OPEN_PORTS, "no")
    root.update_idletasks()
    assert not cfg.is_item_visible(PORT)
    assert str(entry.cget("state")) == "disabled"
    assert entry.get() == "0"
    assert not _error_showing(entry)


def test_error_stays_while_the_setting_applies_and_its_value_is_unchanged(root):
    cfg = _port_config()
    entry = _entry(root, cfg, PORT)
    _type(root, entry, "abc")
    assert _error_showing(entry)

    cfg.set_value("syslogUdpPort", 5514)  # another setting
    root.update_idletasks()
    assert cfg.is_item_visible(PORT)
    assert entry.get() == "abc"
    assert _error_showing(entry)


def test_a_model_change_leaves_saves_outline_alone(root):
    # with no error of the entry's own showing, there's nothing to clear: the outline Save's check
    #   draws around a setting goes when the setting is set (see MainWindow._highlight_invalid_fields)
    from scripts.installer.ui.gui.components.validation_state import mark_error_border

    cfg = _port_config()
    entry = _entry(root, cfg, PORT)
    mark_error_border(entry)
    marked = entry.cget("border_color")

    cfg.set_value(PORT, 514)
    root.update_idletasks()
    assert entry.get() == "514"
    assert entry.cget("border_color") == marked

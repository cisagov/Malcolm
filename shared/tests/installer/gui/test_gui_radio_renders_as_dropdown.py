#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A setting whose widget type is RADIO gets the dropdown.

RADIO has no rendering of its own: no setting uses it, and the radio group that used to render it
had fallen behind the dropdown (no profile filtering, raw values as labels, a refused choice left
selected). A setting that asks for it gets the dropdown, with everything the dropdown does.
"""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_constants import PROFILE_HEDGEHOG, WidgetType


def _widget(root, cfg, key):
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    item = cfg.get_item(key)
    item.widget_type = WidgetType.RADIO  # this configuration's item only
    window = customtkinter.CTkToplevel(root)
    frame = customtkinter.CTkFrame(window)
    frame.pack()
    container = create_config_item_widget(frame, key, item, cfg)
    assert container is not None
    container.pack()
    root.update()
    return container._input_widget


def test_radio_setting_gets_a_working_dropdown(root):
    cfg = MalcolmConfig()
    dropdown = _widget(root, cfg, "openPortsSelection")
    assert list(dropdown.cget("values")) == ["no", "yes", "customize"]
    assert dropdown.get() == "no"

    dropdown.set("customize")
    dropdown._installer_select("customize")
    root.update_idletasks()
    assert cfg.get_value("openPortsSelection") == "customize"

    cfg.set_value("openPortsSelection", "yes")  # and it follows the model
    root.update_idletasks()
    assert dropdown.get() == "yes"


def test_radio_setting_choices_are_filtered_by_profile(root):
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", PROFILE_HEDGEHOG)
    dropdown = _widget(root, cfg, "netboxMode")
    assert "local" not in list(dropdown.cget("values"))  # NetBox can't be local on Hedgehog

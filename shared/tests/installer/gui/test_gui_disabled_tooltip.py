#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A disabled setting's tooltip names what it depends on by label, not by internal key."""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig


def test_tooltip_uses_labels(root, monkeypatch):
    import scripts.installer.ui.gui.widgets.config_item_widget as widget_module

    tooltips = {}
    monkeypatch.setattr(widget_module, "add_tooltip", lambda widget, text, *a, **k: tooltips.__setitem__(widget, text))
    cfg = MalcolmConfig()
    key = "authKeycloakRealm"  # disabled under basic authentication
    assert not cfg.is_item_visible(key)

    frame = customtkinter.CTkFrame(root)
    container = widget_module.create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    text = tooltips[container._input_widget]

    assert text.startswith("Disabled: depends on ")
    assert "Authentication Method" in text
    assert "authMode" not in text

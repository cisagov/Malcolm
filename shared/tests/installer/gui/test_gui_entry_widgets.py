#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Entry, number and dropdown widgets: what's typed reaches the model, and model updates don't
rewrite what the user typed."""

import pytest

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig


def _widget(root, cfg, key):
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    frame = customtkinter.CTkFrame(root)
    container = create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    root.update_idletasks()
    return container._input_widget


def _type(entry, text):
    """Replace the entry's text the way select-all and typing does: a delete, then an insert."""
    entry.delete(0, "end")
    if text:
        entry.insert(0, text)


def test_list_entry_keeps_what_was_typed(root):
    cfg = MalcolmConfig()
    entry = _widget(root, cfg, "extraTags")

    _type(entry, "site-a")
    entry._installer_commit()
    assert cfg.get_value("extraTags") == ["site-a"]
    assert entry.get() == "site-a"

    _type(entry, "site-a, lab")
    entry._installer_commit()
    assert cfg.get_value("extraTags") == ["site-a", "lab"]
    assert entry.get() == "site-a, lab"


def test_number_entry_shows_and_sets_zero(root):
    cfg = MalcolmConfig()
    cfg.set_value("indexManagementPolicy", True)
    cfg.set_value("indexManagementReplicas", 2)
    entry = _widget(root, cfg, "indexManagementReplicas")
    assert entry.get() == "2"

    _type(entry, "0")
    entry._installer_commit()
    assert cfg.get_value("indexManagementReplicas") == 0
    assert entry.get() == "0"


def test_number_entry_replacing_the_value_doesnt_pull_in_the_default(root):
    cfg = MalcolmConfig()
    cfg.set_value("lsWorkers", 4)
    entry = _widget(root, cfg, "lsWorkers")

    _type(entry, "8")
    assert entry.get() == "8"
    entry._installer_commit()
    assert cfg.get_value("lsWorkers") == 8


def test_number_entry_left_blank_puts_the_value_back(root):
    cfg = MalcolmConfig()
    cfg.set_value("lsWorkers", 4)
    entry = _widget(root, cfg, "lsWorkers")

    _type(entry, "")
    entry._installer_commit()
    assert cfg.get_value("lsWorkers") == 4
    assert entry.get() == "4"


def test_number_entry_error_shows_the_validator_message(root):
    cfg = MalcolmConfig()
    entry = _widget(root, cfg, "lsWorkers")
    # the default comes from the host (SYSTEM_INFO["suggested_ls_workers"]), so compare to what it started as
    before = cfg.get_value("lsWorkers")

    _type(entry, "0")
    entry._installer_commit()
    message = entry._installer_error_label.cget("text")
    assert "Invalid value" in message
    assert "lsWorkers" not in message
    assert cfg.get_value("lsWorkers") == before

    _type(entry, "1.5")
    entry._installer_commit()
    assert "whole number" in entry._installer_error_label.cget("text")


def test_entry_follows_model_changes(root):
    cfg = MalcolmConfig()
    entry = _widget(root, cfg, "lsWorkers")
    cfg.set_value("lsWorkers", 3)
    assert entry.get() == "3"


def test_dropdown_shows_nothing_picked_when_the_model_has_no_choice(root):
    cfg = MalcolmConfig()
    cfg.set_value("secondaryDocumentStore", True)
    dropdown = _widget(root, cfg, "opensearchSecondaryMode")
    assert dropdown.get() == ""

    cfg.set_value("opensearchSecondaryMode", "elasticsearch-remote")
    assert dropdown.get() == "elasticsearch-remote"


def test_help_text_is_a_tooltip_on_every_label(root):
    from scripts.installer.ui.gui.components.tooltip import _resolve_text
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    cfg = MalcolmConfig()
    frame = customtkinter.CTkFrame(root)
    wrong = []
    for key, item in cfg.get_all_config_items().items():
        container = create_config_item_widget(frame, key, item, cfg)
        tip = _resolve_text(getattr(container._label, "_tooltip_text", ""))
        if tip != item.question.strip():
            wrong.append(key)
    assert wrong == []

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A password prompt's header shows the current value as the menus do: masked, or for a write-only
secret (the administrator password, stored as a hash), "(set)" / "(not set)", not "empty"."""

import getpass

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.menu_builder import ValueFormatter
from scripts.installer.ui.shared.prompt_utils import prompt_config_item_value
from scripts.malcolm_common import UserInterfaceMode


def _header(cfg, key, monkeypatch):
    seen = []
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": seen.append(prompt) or "")
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    prompt_config_item_value(ui_mode=UserInterfaceMode.InteractionInput, config_item=cfg.get_item(key), malcolm_config=cfg)
    return seen[0].splitlines()[0]


def test_write_only_secret(monkeypatch):
    cfg = MalcolmConfig()
    header = _header(cfg, "authAdminPassword", monkeypatch)
    assert header == "Administrator Password (current: (not set))"
    assert header.endswith(f"(current: {ValueFormatter.format_item_value(cfg, 'authAdminPassword', cfg.get_item('authAdminPassword'))})")


def test_ordinary_secret_is_masked(monkeypatch):
    cfg = MalcolmConfig()
    cfg.set_value("authEmailPassword", "hunter22")
    header = _header(cfg, "authEmailPassword", monkeypatch)
    assert header == "Email Account Password (current: ********)"
    assert "hunter22" not in header

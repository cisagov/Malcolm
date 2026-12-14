#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Password entries: a new value is confirmed in a second entry, and a write-only secret (the
administrator password) says whether one is stored."""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig

ADMIN_PASSWORD = "authAdminPassword"
ARKIME_SECRET = "authArkimePasswordSecret"


def _widget(root, cfg, key):
    from scripts.installer.ui.gui.widgets.config_item_widget import create_config_item_widget

    frame = customtkinter.CTkFrame(root)
    container = create_config_item_widget(frame, key, cfg.get_item(key), cfg)
    root.update_idletasks()
    entry = container._input_widget
    return entry, entry._installer_confirm_entry


def _type(entry, text):
    entry.delete(0, "end")
    if text:
        entry.insert(0, text)


def _commit(entry):
    entry._installer_commit()


def test_value_set_only_once_both_entries_match(root):
    cfg = MalcolmConfig()
    entry, confirm = _widget(root, cfg, ADMIN_PASSWORD)

    _type(entry, "correct-horse")
    _commit(entry)
    assert cfg.get_value(ADMIN_PASSWORD) == ""
    # moving on from the first entry isn't a mismatch yet
    assert not entry._installer_error_label.winfo_ismapped()

    _type(confirm, "correct-horse")
    _commit(confirm)
    assert cfg.get_value(ADMIN_PASSWORD) == "correct-horse"


def test_mismatch_is_reported_and_nothing_set(root):
    cfg = MalcolmConfig()
    entry, confirm = _widget(root, cfg, ADMIN_PASSWORD)
    _type(entry, "correct-horse")
    _type(confirm, "battery-staple")
    _commit(confirm)
    root.update_idletasks()
    assert cfg.get_value(ADMIN_PASSWORD) == ""
    assert "match" in entry._installer_error_label.cget("text")


def test_editing_the_first_entry_clears_the_second(root):
    cfg = MalcolmConfig()
    entry, confirm = _widget(root, cfg, ADMIN_PASSWORD)
    _type(entry, "correct-horse")
    _type(confirm, "correct-horse")
    _commit(confirm)
    _type(entry, "correct-horse-2")
    assert confirm.get() == ""
    assert cfg.get_value(ADMIN_PASSWORD) == "correct-horse"


def test_write_only_status(root):
    cfg = MalcolmConfig()
    entry, confirm = _widget(root, cfg, ADMIN_PASSWORD)
    status = entry._installer_status_label
    assert entry.get() == "" and confirm.get() == ""
    assert "None is set yet" in status.cget("text")

    _type(entry, "correct-horse")
    _type(confirm, "correct-horse")
    _commit(confirm)
    assert "A new one will be saved" in status.cget("text")


def test_write_only_status_when_stored(root):
    cfg = MalcolmConfig()
    cfg._note_stored_secrets({"MALCOLM_PASSWORD": "JDYkc2FsdCRoYXNo"})
    entry, _ = _widget(root, cfg, ADMIN_PASSWORD)
    assert "One is set" in entry._installer_status_label.cget("text")


def test_readable_secret_starts_filled_and_can_be_cleared(root):
    cfg = MalcolmConfig()
    cfg.set_value(ARKIME_SECRET, "old-secret")
    entry, confirm = _widget(root, cfg, ARKIME_SECRET)
    assert entry.get() == "old-secret" and confirm.get() == "old-secret"

    _type(entry, "")
    _commit(entry)
    assert cfg.get_value(ARKIME_SECRET) == ""


def test_connection_test_button(root):
    import time
    from unittest import mock

    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", "hedgehog")
    key = "opensearchPrimaryPassword"
    calls = []

    def fake_run(config, overrides):
        calls.append(config.get_value(key))
        return True, "Connected to https://malcolm.example.org:9200 (200 OK)"

    item = cfg.get_item(key)
    item.metadata = {**item.metadata, "action": {"label": "Test Connection", "run": fake_run}}
    entry, confirm = _widget(root, cfg, key)
    assert entry._installer_action_button.cget("text") == "Test Connection"

    _type(entry, "s3cret")
    _type(confirm, "s3cret")
    entry._installer_action_button.invoke()
    deadline = time.time() + 5
    while "Connected" not in entry._installer_action_result.cget("text") and time.time() < deadline:
        root.update()
        time.sleep(0.02)
    # what was typed is committed before the test runs
    assert calls == ["s3cret"]
    assert "Connected" in entry._installer_action_result.cget("text")


def test_mismatched_entries_are_a_problem_for_save(root):
    cfg = MalcolmConfig()
    cfg.set_value(ARKIME_SECRET, "old-secret")
    entry, confirm = _widget(root, cfg, ARKIME_SECRET)
    assert entry._installer_pending_problem() is None

    _type(entry, "new-secret")
    _type(confirm, "new-secrex")
    problem = entry._installer_pending_problem()
    assert problem and "match" in problem
    assert cfg.get_value(ARKIME_SECRET) == "old-secret"

    _type(confirm, "new-secret")
    assert entry._installer_pending_problem() is None
    assert cfg.get_value(ARKIME_SECRET) == "new-secret"


def test_save_stops_on_mismatched_entries(root):
    from scripts.installer.core.install_context import InstallContext
    from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
    from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION
    from scripts.installer.ui.gui.main_window import MainWindow

    cfg = MalcolmConfig()
    window = MainWindow(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    tab = window._ensure_tab_built(KEY_MENU_ITEM_AUTHENTICATION)
    entry = tab.widgets["authArkimeWisePin"]._input_widget
    _type(entry, "1234")
    _type(entry._installer_confirm_entry, "4321")
    issues = window._pending_entry_issues()
    assert [i.key for i in issues] == ["authArkimeWisePin"]


def test_fixing_the_entries_clears_the_highlight(root):
    from scripts.installer.core.install_context import InstallContext
    from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
    from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION
    from scripts.installer.ui.gui.components.styles import ERROR_BORDER_COLOR
    from scripts.installer.ui.gui.main_window import MainWindow

    cfg = MalcolmConfig()
    window = MainWindow(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    tab = window._ensure_tab_built(KEY_MENU_ITEM_AUTHENTICATION)
    entry = tab.widgets["authArkimeWisePin"]._input_widget
    confirm = entry._installer_confirm_entry
    _type(entry, "1234")
    _type(confirm, "4321")
    window._highlight_invalid_fields(window._pending_entry_issues())
    root.update_idletasks()
    assert confirm.cget("border_color") == ERROR_BORDER_COLOR
    assert entry._installer_error_label.winfo_manager()  # shown

    _type(confirm, "1234")
    confirm._installer_commit()
    root.update_idletasks()
    assert cfg.get_value("authArkimeWisePin") == "1234"
    assert confirm.cget("border_color") != ERROR_BORDER_COLOR
    assert entry.cget("border_color") != ERROR_BORDER_COLOR
    assert not entry._installer_error_label.winfo_manager()  # hidden

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Red error borders change only the setting that has the problem, and go back to the borders the
widgets had (not to a fixed default) once it's fixed."""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.validation import ValidationIssue
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.ui.gui.components.styles import ERROR_BORDER_COLOR
from scripts.malcolm_constants import WidgetType

ADMIN_PASSWORD = "authAdminPassword"
ADMIN_USERNAME = "authAdminUsername"


def _window(root):
    from scripts.installer.ui.gui.main_window import MainWindow

    window = MainWindow(MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    for menu_key in list(window._pending_tabs):
        window._ensure_tab_built(menu_key)
    window._show_validation_issues_dialog = lambda _issues: None
    return window


def _tab_of(window, key):
    return window.tabs[window.key_to_tab[key]]


def _borders(window, skip_key=None):
    """{widget path: (border_color, border_width)} for every widget of every setting that has a border."""
    result = {}
    for tab in window.tabs.values():
        for key, widget in tab.widgets.items():
            if key == skip_key:
                continue
            stack = [widget] + ([tab.panel_map[key]] if key in tab.panel_map else [])
            while stack:
                current = stack.pop()
                stack.extend(current.winfo_children())
                try:
                    result[str(current)] = (current.cget("border_color"), current.cget("border_width"))
                except Exception:
                    pass
    return result


def _mismatch_and_save(root, window):
    entry = _tab_of(window, ADMIN_PASSWORD).widgets[ADMIN_PASSWORD]._input_widget
    confirm = entry._installer_confirm_entry
    entry.insert(0, "correct-horse")
    confirm.insert(0, "battery-staple")
    confirm._installer_commit()
    window._on_save()
    root.update_idletasks()
    return entry, confirm


def test_save_leaves_other_settings_borders_alone(root):
    window = _window(root)
    before = _borders(window, skip_key=ADMIN_PASSWORD)

    _mismatch_and_save(root, window)

    assert _borders(window, skip_key=ADMIN_PASSWORD) == before


def test_widgets_without_a_border_dont_get_one(root):
    window = _window(root)
    _mismatch_and_save(root, window)

    stack = [_tab_of(window, ADMIN_PASSWORD).widgets[ADMIN_PASSWORD]]
    while stack:
        current = stack.pop()
        stack.extend(current.winfo_children())
        if isinstance(current, customtkinter.CTkLabel):
            assert current.cget("border_width") == 0, f"{current} got a border"


def test_fixing_the_setting_restores_its_borders(root):
    window = _window(root)
    before = _borders(window)

    entry, confirm = _mismatch_and_save(root, window)
    assert _tab_of(window, ADMIN_PASSWORD).panel_map[ADMIN_PASSWORD].cget("border_color") == ERROR_BORDER_COLOR

    entry.delete(0, "end")
    confirm.delete(0, "end")
    entry.insert(0, "correct-horse")
    confirm.insert(0, "correct-horse")
    confirm._installer_commit()
    root.update_idletasks()

    assert _borders(window) == before


def test_a_flagged_dropdown_is_outlined_and_restored(root):
    window = _window(root)
    cfg = window.malcolm_config
    key = next(
        k
        for tab in window.tabs.values()
        for k in tab.panel_map
        if (item := cfg.get_item(k)) and item.widget_type == WidgetType.SELECT
    )
    panel = _tab_of(window, key).panel_map[key]
    before = (panel.cget("border_color"), panel.cget("border_width"))

    window._highlight_invalid_fields([ValidationIssue(key=key, label=key, message="test")])
    assert panel.cget("border_color") == ERROR_BORDER_COLOR

    window._clear_error_highlighting()
    assert (panel.cget("border_color"), panel.cget("border_width")) == before


def test_a_valid_entry_commit_keeps_the_entry_border(root):
    window = _window(root)
    entry = _tab_of(window, ADMIN_USERNAME).widgets[ADMIN_USERNAME]._input_widget
    before = (entry.cget("border_color"), entry.cget("border_width"))

    entry.delete(0, "end")
    entry.insert(0, "someone")
    entry._installer_commit()

    assert window.malcolm_config.get_value(ADMIN_USERNAME) == "someone"
    assert (entry.cget("border_color"), entry.cget("border_width")) == before

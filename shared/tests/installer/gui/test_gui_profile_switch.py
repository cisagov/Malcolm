#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Run Profile at the top of the Runtime tab: changing it asks first, then rebuilds the window."""

import time

import pytest

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_RUNTIME_SETTINGS
from scripts.installer.utils.exceptions import ConfigValueValidationError
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM, WidgetType


@pytest.fixture
def dialogs(monkeypatch):
    """Stand-ins for the confirmation and message dialogs; set answers["confirm"] for the answer."""
    import scripts.installer.ui.gui.components.dialog as dialog_module

    state = {"confirm": False, "asked": [], "messages": []}

    def confirm(_parent, message, **_kwargs):
        state["asked"].append(message)
        return state["confirm"]

    monkeypatch.setattr(dialog_module, "show_confirmation_dialog", confirm)
    monkeypatch.setattr(dialog_module, "show_message_dialog", lambda _p, message, **_k: state["messages"].append(message))
    return state


def _settle(root, ms=50):
    """Run the event loop until ms have passed, so the profile switch's rebuild timer fires."""
    done = []
    root.after(ms, lambda: done.append(True))
    while not done:
        root.update()
        time.sleep(0.005)


def _window(root, cfg):
    from scripts.installer.ui.gui.main_window import MainWindow

    return MainWindow(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)


def _profile_dropdown(window):
    # Runtime is the last tab, so it isn't built until it's needed
    return window._ensure_tab_built(KEY_MENU_ITEM_RUNTIME_SETTINGS).widget_map[KEY_CONFIG_ITEM_MALCOLM_PROFILE]._input_widget


def test_run_profile_is_on_the_runtime_tab(root):
    window = _window(root, MalcolmConfig())
    assert window.key_to_tab[KEY_CONFIG_ITEM_MALCOLM_PROFILE] == KEY_MENU_ITEM_RUNTIME_SETTINGS
    assert _profile_dropdown(window).get() == PROFILE_MALCOLM


def test_window_opens_with_the_loaded_profile(root):
    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    window = _window(root, cfg)
    assert window.selected_profile == PROFILE_HEDGEHOG
    assert root.title() == "Hedgehog Installer Configuration"


def test_declining_the_switch_changes_nothing(root, dialogs):
    cfg = MalcolmConfig()
    window = _window(root, cfg)
    before = {key: cfg.get_value(key) for key in cfg.get_all_config_items()}

    dropdown = _profile_dropdown(window)
    dropdown._installer_select(PROFILE_HEDGEHOG)
    _settle(root)

    assert dialogs["asked"], "should have asked before switching"
    assert {key: cfg.get_value(key) for key in cfg.get_all_config_items()} == before
    assert dropdown.get() == PROFILE_MALCOLM
    assert window.selected_profile == PROFILE_MALCOLM


def test_confirming_the_switch_rebuilds_and_reports_changes(root, dialogs):
    cfg = MalcolmConfig()
    window = _window(root, cfg)
    old_runtime_tab = window._ensure_tab_built(KEY_MENU_ITEM_RUNTIME_SETTINGS)
    dialogs["confirm"] = True

    _profile_dropdown(window)._installer_select(PROFILE_HEDGEHOG)
    _settle(root)  # the rebuild runs once the dropdown's callback has finished

    assert cfg.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE) == PROFILE_HEDGEHOG
    assert window.selected_profile == PROFILE_HEDGEHOG
    assert root.title() == "Hedgehog Installer Configuration"
    assert window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS] is not old_runtime_tab
    assert _profile_dropdown(window).get() == PROFILE_HEDGEHOG
    # the switch's cascades are listed
    assert dialogs["messages"] and "NetBox Mode" in dialogs["messages"][0]


def test_old_widgets_dont_break_set_value_after_a_rebuild(root, dialogs):
    cfg = MalcolmConfig()
    window = _window(root, cfg)
    dialogs["confirm"] = True
    _profile_dropdown(window)._installer_select(PROFILE_HEDGEHOG)
    _settle(root)

    # every dropdown from before the rebuild is destroyed; changing its setting must still work
    for key, item in cfg.get_all_config_items().items():
        if key == KEY_CONFIG_ITEM_MALCOLM_PROFILE or item.widget_type != WidgetType.SELECT:
            continue
        values = [c[0] if isinstance(c, tuple) else c for c in (item.choices or [])]
        others = [v for v in values if v != cfg.get_value(key)]
        if others:
            try:
                cfg.set_value(key, others[0])
            except ConfigValueValidationError:
                pass  # a choice this profile doesn't allow; only a failing observer matters here

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A tab leaves out the other profile's settings, judged with the values set when it's built. When
a change alters what it leaves out (choosing remote OpenSearch brings its URL), the tab is rebuilt,
so the window always shows what a freshly built one would."""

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
from scripts.malcolm_constants import PROFILE_HEDGEHOG, WidgetType

LIVE = "captureLiveNetworkTraffic"
MODE = "opensearchPrimaryMode"
REMOTE = "opensearch-remote"
LOCAL = "opensearch-local"


def _settle(root, ms=50):
    """Run the event loop until ms have passed, so the rebuild check's timer fires."""
    done = []
    root.after(ms, lambda: done.append(True))
    while not done:
        root.update()
        time.sleep(0.005)


def _window(root, cfg):
    from scripts.installer.ui.gui.main_window import MainWindow

    window = MainWindow(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    for menu_key in list(window._pending_tabs) + list(window._partial_tabs):
        window._ensure_tab_built(menu_key)
    return window


def _shown(window):
    return {menu_key: set(tab.widgets) for menu_key, tab in window.tabs.items()}


def _input(window, key):
    return window.tabs[window.key_to_tab[key]].widgets[key]._input_widget


def _change(root, window, key, value):
    """Change a setting through its widget, as the user would."""
    widget = _input(window, key)
    if window.malcolm_config.get_item(key).widget_type == WidgetType.CHECKBOX:
        if bool(widget.get()) != bool(value):
            widget.toggle()
    else:
        widget.set(value)
        widget._installer_select(value)
    _settle(root)


def _hedgehog(cfg):
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)


def _malcolm_remote(cfg):
    cfg.set_value(MODE, REMOTE)


def _malcolm_live(cfg):
    cfg.set_value(LIVE, True)


CASES = {
    # appear: built with local OpenSearch, the remote URL and account were left out
    "malcolm, remote opensearch": (None, MODE, REMOTE),
    # disappear: built with remote OpenSearch, going local leaves them out again
    "malcolm, back to local opensearch": (_malcolm_remote, MODE, LOCAL),
    # Hedgehog's ICS, intel feed and Suricata rule settings apply once live capture is on
    "hedgehog, live capture": (_hedgehog, LIVE, True),
    # Arkime live capture and WISE apply to Malcolm with live capture and remote OpenSearch
    "malcolm live, remote opensearch": (_malcolm_live, MODE, REMOTE),
}


@pytest.mark.parametrize("case", list(CASES))
def test_tabs_show_what_a_fresh_window_would(root, case):
    setup, key, value = CASES[case]
    cfg = MalcolmConfig()
    if setup:
        setup(cfg)
    window = _window(root, cfg)

    _change(root, window, key, value)
    shown = _shown(window)

    for child in root.winfo_children():
        child.destroy()
    assert shown == _shown(_window(root, cfg))


def test_remote_opensearch_settings_appear(root):
    window = _window(root, MalcolmConfig())
    _change(root, window, MODE, REMOTE)

    runtime = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS]
    for key in ("opensearchPrimaryUrl", "opensearchPrimaryUsername", "opensearchPrimaryPassword"):
        assert key in runtime.widgets
        assert _input(window, key).cget("state") == "normal"


def test_text_typed_before_a_rebuild_is_kept(root):
    cfg = MalcolmConfig()
    window = _window(root, cfg)
    runtime = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS]
    key = next(
        k
        for k, container in runtime.widgets.items()
        if cfg.get_item(k).widget_type == WidgetType.TEXT
        and str(getattr(container, "_input_widget", None) and container._input_widget.cget("state")) == "normal"
    )
    entry = _input(window, key)
    entry.delete(0, "end")
    entry.insert(0, "typed-not-committed")  # no pause, focus-out or Enter yet

    _change(root, window, MODE, REMOTE)

    assert window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS] is not runtime  # rebuilt
    assert str(cfg.get_value(key)) == "typed-not-committed"


def test_an_unrelated_change_doesnt_rebuild(root):
    cfg = MalcolmConfig()
    window = _window(root, cfg)
    tabs_before = dict(window.tabs)

    _change(root, window, "dashboardsDarkMode", not cfg.get_value("dashboardsDarkMode"))

    assert window.tabs == tabs_before


def test_old_contents_stay_until_the_new_ones_are_built(root, monkeypatch):
    from scripts.installer.ui.gui.tabs.base_tab import BaseTab

    window = _window(root, MalcolmConfig())
    old_tab = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS]
    old_scroller = old_tab._scrollable_frame
    seen = []
    finish = BaseTab.finish_rendering

    def watched_finish(tab):
        finish(tab)
        if tab.menu_item_key == KEY_MENU_ITEM_RUNTIME_SETTINGS:
            # the old contents are still there, and the new ones aren't shown yet
            seen.append((bool(old_scroller.winfo_exists()), tab.parent_frame.winfo_manager()))

    monkeypatch.setattr(BaseTab, "finish_rendering", watched_finish)
    _change(root, window, MODE, REMOTE)

    assert seen == [(True, "")]
    assert not old_scroller.winfo_exists()
    assert window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS].parent_frame.winfo_manager() == "pack"


def test_rebuilds_dont_pile_up_or_change_the_background(root):
    window = _window(root, MalcolmConfig())
    tab_frame = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS].parent_frame
    background = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS]._tab_bg

    for value in (REMOTE, LOCAL, REMOTE):
        _change(root, window, MODE, value)

    rebuilt = window.tabs[KEY_MENU_ITEM_RUNTIME_SETTINGS]
    assert rebuilt.parent_frame.master is tab_frame
    assert len(tab_frame.winfo_children()) == 1
    assert rebuilt._tab_bg == background

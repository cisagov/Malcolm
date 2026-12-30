#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Configuration tabs build when first needed: the showing tab right away, the rest in the
background, or immediately when switched to (by a click, search, or a validation jump)."""

import time
from types import SimpleNamespace

from gui_requirements import require_gui

require_gui()

from scripts.installer.core.install_context import InstallContext  # noqa: E402
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.configs.constants.menu_item_keys import (
    KEY_MENU_ITEM_ANALYSIS,
    KEY_MENU_ITEM_NETWORK,
    KEY_MENU_ITEM_RUNTIME_SETTINGS,
    KEY_MENU_ITEM_STORAGE,
)


def _window(root, cfg=None):
    from scripts.installer.ui.gui.main_window import MainWindow

    return MainWindow(cfg or MalcolmConfig(), InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)


def _a_setting_on(window, menu_key):
    return next(key for key, tab in window.key_to_tab.items() if tab == menu_key)


def test_tabs_are_in_the_order_people_change_things():
    from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
    from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_ENRICHMENT

    tabs = [key for key in MAIN_MENU_ITEM_KEYS if key.startswith("menu")]
    assert tabs[:5] == [
        KEY_MENU_ITEM_ANALYSIS,
        KEY_MENU_ITEM_ENRICHMENT,
        KEY_MENU_ITEM_NETWORK,
        KEY_MENU_ITEM_STORAGE,
        KEY_MENU_ITEM_RUNTIME_SETTINGS,
    ]


def test_only_the_showing_tab_is_started_at_first(root):
    window = _window(root)
    first = list(window.tab_labels)[0]
    assert first == KEY_MENU_ITEM_ANALYSIS
    # partly rendered (enough to fill the window) or, on a fast machine, finished
    assert set(window.tabs) | set(window._partial_tabs) == {first}
    assert KEY_MENU_ITEM_RUNTIME_SETTINGS in window._pending_tabs
    # settings on unbuilt tabs can still be found
    assert set(window.key_to_tab.values()) == set(window.tab_labels)


def test_switching_to_a_tab_builds_it(root):
    window = _window(root)
    window._switch_to_tab(KEY_MENU_ITEM_RUNTIME_SETTINGS)
    assert KEY_MENU_ITEM_RUNTIME_SETTINGS in window.tabs
    assert KEY_MENU_ITEM_RUNTIME_SETTINGS not in window._pending_tabs
    assert window.tab_view.get() == window.tab_labels[KEY_MENU_ITEM_RUNTIME_SETTINGS]


def test_validation_highlighting_builds_the_tab_it_needs(root):
    window = _window(root)
    key = _a_setting_on(window, KEY_MENU_ITEM_STORAGE)
    window._highlight_invalid_fields([SimpleNamespace(key=key)])
    assert KEY_MENU_ITEM_STORAGE in window.tabs


def _run_until(root, condition, seconds=120):
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        root.update()
        time.sleep(0.005)
    return condition()


def test_the_rest_build_in_the_background_once_displayed(root):
    window = _window(root)
    window.display()
    assert _run_until(root, lambda: not window._pending_tabs and not window._partial_tabs)
    assert set(window.tabs) == set(window.tab_labels)


def test_a_clicked_tab_builds_before_the_others(root):
    window = _window(root)
    window.display()
    last = list(window.tab_labels)[-1]
    window.tab_view.set(window.tab_labels[last])
    window._on_tab_selected()  # what a click on the tab calls
    assert _run_until(root, lambda: last in window.tabs)
    # it went first: no tab finished before it except perhaps the first tab, which is partly
    # rendered with the window. (Don't check what's still unbuilt: one root.update() can run the
    # whole background build, since each slice schedules the next a millisecond later.)
    order = list(window.tabs)
    first = list(window.tab_labels)[0]
    assert [key for key in order[: order.index(last)] if key != first] == []


def test_building_happens_in_slices(root):
    """The event loop gets control back while a big tab builds, instead of one long freeze."""
    window = _window(root)
    base_tab = window._start_tab(KEY_MENU_ITEM_NETWORK)
    slices = 0
    while not base_tab.render_some(window._BUILD_SLICE_SECONDS):
        slices += 1
    assert slices > 1
    assert base_tab.rendered_items

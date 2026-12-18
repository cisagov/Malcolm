#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A tab's sub-menus (Analysis > Zeek, Authentication > Email Alert Sender, ...) show as labeled
groups holding their settings, with the heading dimmed while the sub-menu doesn't apply."""

from gui_requirements import require_gui

require_gui()

import customtkinter  # noqa: E402  (only importable once require_gui() has passed)

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.configs.constants.menu_item_keys import (
    KEY_MENU_ITEM_ANALYSIS,
    KEY_MENU_ITEM_ANALYSIS_ZEEK,
    KEY_MENU_ITEM_AUTHENTICATION,
    KEY_MENU_ITEM_AUTHENTICATION_ARKIME,
    KEY_MENU_ITEM_AUTHENTICATION_EMAIL,
)


def _tab(root, cfg, menu_key):
    from scripts.installer.ui.gui.tabs.base_tab import BaseTab

    frame = customtkinter.CTkFrame(root)
    tab = BaseTab(frame, cfg, menu_key)
    root.update_idletasks()
    return tab


def _inside(widget, ancestor):
    while widget is not None:
        if widget is ancestor:
            return True
        widget = widget.master
    return False


def test_sub_menus_are_labeled_groups(root):
    cfg = MalcolmConfig()
    tab = _tab(root, cfg, KEY_MENU_ITEM_AUTHENTICATION)
    assert {KEY_MENU_ITEM_AUTHENTICATION_ARKIME, KEY_MENU_ITEM_AUTHENTICATION_EMAIL} <= set(tab._groups)
    frame, heading = tab._groups[KEY_MENU_ITEM_AUTHENTICATION_EMAIL]
    assert heading.cget("text") == "Email Alert Sender"
    # its settings are inside the group; settings directly on the tab aren't in any group
    for key in ("authEmailSender", "authEmailUsername", "authEmailPassword"):
        assert _inside(tab.widget_map[key], frame), key
    assert not any(_inside(tab.widget_map["authMode"], f) for f, _ in tab._groups.values())


def test_nested_settings_stay_in_their_group(root):
    cfg = MalcolmConfig()
    tab = _tab(root, cfg, KEY_MENU_ITEM_ANALYSIS)
    frame, heading = tab._groups[KEY_MENU_ITEM_ANALYSIS_ZEEK]
    assert heading.cget("text") == "Zeek"
    zeek_keys = [key for key, group in tab._group_of.items() if group == KEY_MENU_ITEM_ANALYSIS_ZEEK]
    assert zeek_keys and all(_inside(tab.widget_map[k], frame) for k in zeek_keys if k in tab.widget_map)


def test_no_group_for_a_sub_menu_with_nothing_for_this_profile(root):
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", "hedgehog")
    tab = _tab(root, cfg, KEY_MENU_ITEM_AUTHENTICATION)
    assert KEY_MENU_ITEM_AUTHENTICATION_EMAIL not in tab._groups
    assert KEY_MENU_ITEM_AUTHENTICATION_ARKIME in tab._groups


def test_heading_dims_while_the_sub_menu_doesnt_apply(root):
    cfg = MalcolmConfig()
    tab = _tab(root, cfg, KEY_MENU_ITEM_AUTHENTICATION)
    _, heading = tab._groups[KEY_MENU_ITEM_AUTHENTICATION_EMAIL]
    normal = heading.cget("text_color")
    cfg.set_value("opensearchPrimaryMode", "opensearch-remote")
    root.update_idletasks()
    assert heading.cget("text_color") != normal
    cfg.set_value("opensearchPrimaryMode", "opensearch-local")
    root.update_idletasks()
    assert heading.cget("text_color") == normal

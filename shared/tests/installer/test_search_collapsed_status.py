#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Search results tell a setting that's only inside collapsed sections ("collapsed": open them) from
one its rules hide ("hidden": enable what it depends on)."""

import re

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.search_utils import format_search_results_text


def _row(text, label):
    for line in text.splitlines():
        if re.search(rf"\s{re.escape(label)}\s", line):
            return line.split()
    raise AssertionError(f"{label} not in results:\n{text}")


def _status(text, label):
    row = " ".join(_row(text, label))
    return re.search(r"\b(visible|hidden|collapsed|section)\b", row).group(1)


def test_collapsed_and_hidden():
    cfg = MalcolmConfig()  # every section collapsed, basic authentication
    text = format_search_results_text(cfg, "password", [], colorize=False)

    assert _status(text, "Administrator Password") == "collapsed"
    assert _status(text, "Keycloak Bootstrap Admin Password") == "hidden"
    assert "open those sections" in text
    assert "enable their dependencies" in text


def test_open_section_makes_it_visible_with_its_number():
    cfg = MalcolmConfig()
    cfg.toggle_menu_item_expanded("menuAuthentication")
    displayed = ["menuAuthentication", "authMode", "authAdminUsername", "authAdminPassword"]
    text = format_search_results_text(cfg, "administrator password", displayed, colorize=False)

    assert _status(text, "Administrator Password") == "visible"
    assert re.search(r"^\s*4\s+Administrator Password", text, re.M)

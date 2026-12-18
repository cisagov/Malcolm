#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""What the interfaces show about a setting's dependencies names settings and menus by their labels,
never by internal keys (menuAuthentication, authMode)."""

import re

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.labels import setting_display_label
from scripts.installer.ui.shared.search_utils import format_search_results_text


def _internal_keys(cfg, text):
    keys = set(cfg.get_all_config_items())
    return {w for w in re.findall(r"\b[a-z][a-zA-Z0-9]*[A-Z][a-zA-Z0-9]*\b", text) if w in keys or w.startswith("menu")}


def test_setting_display_label():
    cfg = MalcolmConfig()
    assert setting_display_label(cfg, "authMode") == "Authentication Method"
    assert setting_display_label(cfg, "menuAuthentication") == "Authentication Settings"
    assert setting_display_label(cfg, "noSuchKey") == "noSuchKey"


@pytest.mark.parametrize("profile", ["malcolm", "hedgehog"])
@pytest.mark.parametrize("term", ["wise", "netbox", "password", "keycloak", "opensearch", "capture", "ldap"])
def test_search_results_use_labels(profile, term):
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", profile)
    text = format_search_results_text(cfg, term, [], colorize=False)
    assert not _internal_keys(cfg, text), text
    assert "-." not in text

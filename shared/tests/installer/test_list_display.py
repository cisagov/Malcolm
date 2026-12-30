#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The TUI/DUI menus, prompts and summaries show a list setting as its items separated by commas,
as the GUI does, not in Python list syntax. Display only: the stored value is still the list."""

import tempfile

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.ui.shared.menu_builder import ValueFormatter
from scripts.installer.utils.summary_utils import format_scalar, format_summary_value

DATASETS = "logstashNetBoxEnrichedDatasets"


@pytest.mark.parametrize(
    "value, shown",
    [(["default"], "default"), (["ics", "all"], "ics, all"), ([], "empty"), (("a", "b"), "a, b")],
)
def test_format_scalar_lists(value, shown):
    assert format_scalar(value, empty_label="empty") == shown


def test_menu_shows_items_and_the_value_stays_a_list():
    cfg = MalcolmConfig()
    cfg.set_value(DATASETS, ["ics", "all"])

    assert ValueFormatter.format_item_value(cfg, DATASETS, cfg.get_item(DATASETS)) == "ics, all"
    assert format_summary_value("NetBox-Enriched Log Types", cfg.get_value(DATASETS)) == "ics, all"
    assert cfg.get_value(DATASETS) == ["ics", "all"]


def test_written_value_is_unchanged():
    cfg = MalcolmConfig()
    cfg.set_value(DATASETS, ["ics", "all"])
    with tempfile.TemporaryDirectory() as d:
        cfg.generate_env_files(d)
        loaded = MalcolmConfig()
        loaded.load_from_env_files(d)
    assert loaded.get_value(DATASETS) == ["ics", "all"]

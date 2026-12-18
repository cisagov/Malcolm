#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The GUI's value/text conversions (scripts/installer/ui/gui/value_format.py), which run without tkinter."""

import pytest

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.config_item import ListOfStringsConfigItem
from scripts.installer.ui.gui.value_format import (
    UNCHANGED,
    choice_pairs,
    display_for_value,
    entry_text_matches,
    format_entry_text,
    parse_number_text,
    validation_message,
)
from scripts.installer.utils.exceptions import ConfigValueValidationError
from scripts.malcolm_constants import WidgetType


@pytest.mark.parametrize(
    "value, text",
    [
        (None, ""),
        (0, "0"),
        (514, "514"),
        ("", ""),
        ("websecure", "websecure"),
        ([], ""),
        (["default"], "default"),
        (["eth0", "eth1"], "eth0, eth1"),
    ],
)
def test_format_entry_text(value, text):
    assert format_entry_text(value) == text


@pytest.mark.parametrize(
    "text, value, matches",
    [
        # what someone has typed that already means the committed list is left alone
        ("eth0", ["eth0"], True),
        ("eth0,", ["eth0"], True),
        ("eth0,eth1", ["eth0", "eth1"], True),
        ("eth0, eth1", ["eth0", "eth1"], True),
        ("eth0", ["eth0", "eth1"], False),
        ("", [], True),
        # numbers: 0 is a value, not a blank
        ("0", 0, True),
        (" 4 ", 4, True),
        ("", 0, False),
        ("14", 4, False),
        ("", None, True),
        ("abc", 4, False),
        # strings compare as text
        ("websecure", "websecure", True),
        ("websecure ", "websecure", False),
    ],
)
def test_entry_text_matches(text, value, matches):
    assert entry_text_matches(text, value) is matches


@pytest.mark.parametrize(
    "text, accept_blank, expected",
    [
        ("42", False, (42, None)),
        (" 42 ", False, (42, None)),
        ("0", False, (0, None)),
        ("-1", False, (-1, None)),
        ("", True, (None, None)),
        ("   ", True, (None, None)),
        ("", False, (UNCHANGED, None)),
    ],
)
def test_parse_number_text(text, accept_blank, expected):
    assert parse_number_text(text, accept_blank) == expected


@pytest.mark.parametrize("text", ["1.5", "abc", "1e3", "0x10"])
def test_parse_number_text_rejects_non_integers(text):
    value, error = parse_number_text(text, accept_blank=False)
    assert value is UNCHANGED
    assert error


def test_choice_pairs_and_display():
    pairs = choice_pairs(["no", ("unless-stopped", "Unless stopped"), "always"])
    assert pairs == [("no", "no"), ("Unless stopped", "unless-stopped"), ("always", "always")]
    assert display_for_value(pairs, "unless-stopped") == "Unless stopped"
    # a value that isn't a choice shows nothing picked, rather than the first choice
    assert display_for_value(pairs, "") == ""


def test_validation_message_is_the_validators_message():
    cfg = MalcolmConfig()
    with pytest.raises(ConfigValueValidationError) as excinfo:
        cfg.set_value("pipelineWorkers", 0)
    message = validation_message(excinfo.value)
    assert message == "Invalid value"
    assert "pipelineWorkers" not in message


LIST_SAMPLES = {
    "pcapIface": ["eth0", "eth1"],
    "extraTags": ["site-a", "lab"],
    "suricataDisableSids": ["2100498", "2013028"],
    "reachbackRequestAcl": ["10.0.0.1", "192.168.1.10"],
}


def test_every_list_setting_round_trips_through_entry_text():
    """What a list entry shows sets the same list back, so the widget never rewrites it under the user."""
    cfg = MalcolmConfig()
    list_keys = [k for k, it in cfg.get_all_config_items().items() if isinstance(it, ListOfStringsConfigItem)]
    assert list_keys, "expected some list-valued settings"
    for key in list_keys:
        value = LIST_SAMPLES.get(key, cfg.get_value(key))
        cfg.set_value(key, value)
        text = format_entry_text(cfg.get_value(key))
        assert entry_text_matches(text, cfg.get_value(key)), key
        cfg.set_value(key, text)
        assert cfg.get_value(key) == value, key


def test_settings_with_choices_use_a_choice_widget():
    """The TUI/DUI offer an item's choices whatever its widget type, so the GUI should too."""
    cfg = MalcolmConfig()
    free_text = [
        key
        for key, item in cfg.get_all_config_items().items()
        if item.choices and item.widget_type not in (WidgetType.SELECT, WidgetType.RADIO)
    ]
    assert free_text == []


def test_enum_values_match_their_string_choices():
    from enum import Enum

    class Method(Enum):
        REPOSITORY = "repository"
        SKIP = "skip"

    pairs = choice_pairs(["repository", "skip"])
    assert display_for_value(pairs, Method.REPOSITORY) == "repository"
    assert display_for_value(choice_pairs([Method.SKIP]), "skip") == "Method.SKIP"


def test_every_installation_option_dropdown_shows_its_value():
    """InstallContext stores Enums for choices it offers as strings; the dropdown must still show
    the current value, and keep showing a value after it's picked."""
    from scripts.installer.core.install_context import InstallContext

    for platform in ("linux", "macos", "windows"):
        context = InstallContext()
        context.initialize_for_platform(platform)
        for key, item in context.items.items():
            if not item.choices:
                continue
            pairs = choice_pairs(item.choices)
            assert display_for_value(pairs, context.get_value(key)), (platform, key)
            for display, value in pairs:
                context.set_value(key, value)
                assert display_for_value(pairs, context.get_value(key)) == display, (platform, key, value)


def test_progress_status_shows_the_latest_progress_message():
    from scripts.installer.ui.gui.value_format import progress_status_text

    labels = ("info", "START", "SUCCESS", "SKIP")
    entries = [
        ("info", "To start Malcolm run:"),
        ("WARNING", "Reboot this system before starting Malcolm. This installation:\n  - installed Docker"),
    ]
    # warnings stay in the log; the status keeps the last progress message
    assert progress_status_text(entries, labels) == "To start Malcolm run:"
    assert progress_status_text([("info", "\n  line two of a message\nthree")], labels) == "line two of a message"
    assert progress_status_text([("ERROR", "boom")], labels) is None
    assert progress_status_text([("info", "x" * 200)], labels).endswith("…")

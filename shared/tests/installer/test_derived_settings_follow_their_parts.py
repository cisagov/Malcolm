#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A summary setting with a DERIVED rule follows the settings beneath it even after the user set it:
turning live capture on and then every capture method off turns live capture off."""

import pytest

from scripts.installer.core.malcolm_config import LoadSource, MalcolmConfig
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM

CASES = {
    "live capture, hedgehog": (
        PROFILE_HEDGEHOG,
        "captureLiveNetworkTraffic",
        [("liveZeek", False), ("liveSuricata", False), ("liveArkime", False)],
    ),
    "live capture, malcolm": (
        PROFILE_MALCOLM,
        "captureLiveNetworkTraffic",
        [("liveZeek", False), ("liveSuricata", False), ("pcapNetSniff", False)],
    ),
    "cleanup": (PROFILE_MALCOLM, "cleanUpOldArtifacts", [("arkimeManagePCAP", False), ("cleanUpOldIndices", False)]),
    "intel feeds": (
        PROFILE_MALCOLM,
        "zeekPullIntelligenceFeeds",
        [("zeekIntelOnStartup", False), ("zeekIntelCronExpression", "")],
    ),
}


@pytest.mark.parametrize("case", list(CASES))
def test_summary_turns_off_with_its_last_part(case):
    profile, summary, parts = CASES[case]
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", profile)
    if cfg.get_value(summary):
        cfg.set_value(summary, False)
    cfg.set_value(summary, True)  # set by the user
    assert cfg.is_user_set(summary)

    for key, value in parts:
        assert cfg.get_value(summary) is True
        cfg.set_value(key, value)

    assert cfg.get_value(summary) is False


def test_capture_stats_go_off_with_the_last_capture_method():
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", PROFILE_HEDGEHOG)
    cfg.set_value("captureLiveNetworkTraffic", True)
    assert cfg.get_value("captureStats") is True
    for key in ("liveZeek", "liveSuricata", "liveArkime"):
        cfg.set_value(key, False)
    assert cfg.get_value("captureStats") is False


@pytest.mark.parametrize("case", list(CASES))
def test_turning_a_summary_on_still_sticks(case):
    profile, summary, _parts = CASES[case]
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", profile)
    if cfg.get_value(summary):
        cfg.set_value(summary, False)
    cfg.set_value(summary, True)
    assert cfg.get_value(summary) is True


LOADED_PARTS = {
    "live capture, hedgehog": (PROFILE_HEDGEHOG, "captureLiveNetworkTraffic", "liveZeek", True),
    "cleanup": (PROFILE_MALCOLM, "cleanUpOldArtifacts", "arkimeManagePCAP", True),
    "intel feeds": (PROFILE_MALCOLM, "zeekPullIntelligenceFeeds", "zeekIntelCronExpression", "0 3 * * *"),
}


@pytest.mark.parametrize("case", list(LOADED_PARTS))
def test_summary_follows_a_load_after_the_user_set_it(case):
    # the rules brought up to date at the end of a load treat a summary as the user's changes do:
    #   computed from its parts, whoever set it last
    profile, summary, part, value = LOADED_PARTS[case]
    cfg = MalcolmConfig()
    cfg.set_value("malcolmProfile", profile)
    if not cfg.get_value(summary):
        cfg.set_value(summary, True)
    cfg.set_value(summary, False)  # set by the user
    assert cfg.is_user_set(summary)

    with cfg.bulk_load():
        cfg.load_value(part, value, LoadSource.SETTINGS_FILE, "test")

    assert cfg.get_value(part) == value
    assert cfg.get_value(summary) is True


def test_setting_a_part_keeps_its_value_when_it_turns_its_summary_on():
    # threat feeds off (so their cron is blank), then a cron is set: feeds come on to follow it, and
    #   feeds' cascade fills in their other settings, but not the cron that was just set
    cfg = MalcolmConfig()
    cfg.set_value("zeekIntelOnStartup", False)
    cfg.set_value("zeekPullIntelligenceFeeds", False)
    assert cfg.get_value("zeekIntelCronExpression") == ""

    cfg.set_value("zeekIntelCronExpression", "0 3 * * *")

    assert cfg.get_value("zeekIntelCronExpression") == "0 3 * * *"
    assert cfg.get_value("zeekPullIntelligenceFeeds") is True
    assert cfg.get_value("zeekIntelOnStartup") is True  # the cascade still reaches the other settings

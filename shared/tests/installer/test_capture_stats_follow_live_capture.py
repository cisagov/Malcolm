#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Capture statistics go with live capture: on when it's turned on, off (not just hidden) when it's
turned off, like the capture engines."""

from scripts.installer.core.malcolm_config import MalcolmConfig

LIVE = "captureLiveNetworkTraffic"
STATS = "captureStats"


def test_turning_live_capture_off_turns_stats_off():
    cfg = MalcolmConfig()
    assert cfg.get_value(STATS) is False
    cfg.set_value(LIVE, True)
    assert cfg.get_value(STATS) is True

    cfg.set_value(LIVE, False)

    assert cfg.get_value(STATS) is False


def test_stats_turned_off_by_the_user_stay_off_while_capturing():
    cfg = MalcolmConfig()
    cfg.set_value(LIVE, True)
    cfg.set_value(STATS, False)
    assert cfg.get_value(STATS) is False
    assert cfg.get_value(LIVE) is True

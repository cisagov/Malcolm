#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Window placement math: monitors from xrandr, the pointer's monitor, centering and clamping."""

from scripts.installer.ui.gui.window_placement import centered_in, monitor_containing, parse_xrandr_monitors

XRANDR = """Monitors: 2
 0: +*DP-1 2560/597x1440/336+0+0  DP-1
 1: +HDMI-1 1920/527x1080/296+2560+180  HDMI-1
"""
MONITORS = parse_xrandr_monitors(XRANDR)


def test_parse_xrandr_monitors():
    assert MONITORS == [(0, 0, 2560, 1440), (2560, 180, 1920, 1080)]
    assert parse_xrandr_monitors("Monitors: 0\n") == []
    # a monitor left of or above the primary has a negative offset
    assert parse_xrandr_monitors(" 0: +HDMI-1 1920/527x1080/296-1920+0  HDMI-1") == [(-1920, 0, 1920, 1080)]


def test_monitor_containing_the_pointer():
    assert monitor_containing(MONITORS, 100, 100) == MONITORS[0]
    assert monitor_containing(MONITORS, 3000, 500) == MONITORS[1]
    assert monitor_containing(MONITORS, 3000, 50) is None  # above the shorter right monitor


def test_centered_on_a_monitor():
    assert centered_in(MONITORS[1], 900, 700) == (2560 + 510, 180 + 190)


def test_kept_on_the_monitor_when_centering_over_a_parent_near_its_edge():
    parent = (2400, 200, 300, 200)  # straddles the two monitors
    x, y = centered_in(parent, 600, 400, bounds=MONITORS[0])
    assert x + 600 <= 2560 and y >= 0


def test_window_bigger_than_the_monitor_starts_at_its_corner():
    assert centered_in((0, 0, 800, 600), 900, 700) == (0, 0)

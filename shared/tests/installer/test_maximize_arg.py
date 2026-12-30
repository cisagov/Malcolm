#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""--maximize: the GUI's main window starts maximized (the other interfaces ignore it)."""

import argparse

from scripts.installer.args.presentation_args import add_presentation_args


def _parse(*args):
    parser = argparse.ArgumentParser()
    add_presentation_args(parser)
    return parser.parse_args(list(args))


def test_off_unless_given():
    assert _parse().maximize is False
    assert _parse('--maximize').maximize is True


def test_it_goes_with_any_interface():
    # it isn't one of the mutually exclusive interface choices
    assert _parse('--gui', '--maximize').maximize is True
    assert _parse('--tui', '--maximize').maximize is True

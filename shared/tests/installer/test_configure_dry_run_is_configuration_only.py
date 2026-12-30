#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A --configure --dry-run is a preview of a configuration-only run: the interfaces don't offer the
installation options or summarize it as an installation."""

from types import SimpleNamespace

import pytest

from scripts.installer.configs.constants.enums import ControlFlow


@pytest.mark.parametrize(
    "flow, configure, expected",
    [
        (ControlFlow.DRYRUN, True, True),  # --configure --dry-run
        (ControlFlow.CONFIG, True, True),  # --configure
        (ControlFlow.DRYRUN, False, False),  # --dry-run of an installation
        (ControlFlow.INSTALL, False, False),
    ],
)
def test_configuration_only_run(flow, configure, expected):
    import scripts.install as install

    assert install.configuration_only_run(flow, SimpleNamespace(configOnly=configure)) is expected

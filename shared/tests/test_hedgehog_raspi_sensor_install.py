#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Checks on hedgehog-raspi/sensor_install.sh, which builds the Raspberry Pi image's root filesystem.

The script as a whole mounts filesystems and installs packages, so these tests take single shell
functions out of it and run those with bash.

The Malcolm tree the image gets comes from the appliance packager, which lists some of its files with
git (the installer's among them) and carries on when that fails. The build used to discard the
packager's output and never looked at what it made, so a problem there left the installer out of the
image without stopping the build.
"""

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SENSOR_INSTALL = REPO_ROOT / "hedgehog-raspi" / "sensor_install.sh"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

MALCOLM_TREE = (
    "docker-compose.yml",
    "scripts/control.py",
    "scripts/install.py",
    "scripts/installer/__init__.py",
    "scripts/malcolm_auth.py",
    "scripts/malcolm_common.py",
    "scripts/malcolm_constants.py",
    "scripts/malcolm_utils.py",
)


def shell_function(name):
    """The definition of a top-level function in sensor_install.sh (from 'name() {' to its '}')."""
    match = re.search(rf"^{re.escape(name)}\(\) \{{\n.*?^\}}\n", SENSOR_INSTALL.read_text(), re.M | re.S)
    assert match, f"{name}() not found in {SENSOR_INSTALL}"
    return match.group(0)


def run_function(name, *args, stdin=None):
    script = shell_function(name) + f'\n{name} "$@"\n'
    return subprocess.run(["bash", "-c", script, name, *args], input=stdin, capture_output=True, text=True)


def _tree(root, leave_out=()):
    for rel in MALCOLM_TREE:
        if rel not in leave_out:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text("")
    return root


def test_a_complete_malcolm_tree_passes(tmp_path):
    result = run_function("check_malcolm_tree", str(_tree(tmp_path)))
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("missing", ["scripts/installer/__init__.py", "scripts/malcolm_auth.py", "docker-compose.yml"])
def test_a_malcolm_tree_missing_something_fails_and_says_what(tmp_path, missing):
    result = run_function("check_malcolm_tree", str(_tree(tmp_path, leave_out=(missing,))))
    assert result.returncode == 1
    assert missing in result.stderr


def test_the_tree_is_checked_right_after_extracting_and_the_packager_output_is_kept():
    install_files = shell_function("install_files")
    lines = [line.strip() for line in install_files.splitlines()]
    packager = next(i for i, line in enumerate(lines) if "malcolm_appliance_packager.sh" in line)
    assert "/dev/null" not in lines[packager]
    extract = next(i for i, line in enumerate(lines) if line.startswith("tar xzf ./malcolm_"))
    assert lines[extract + 1] == 'check_malcolm_tree "$SENSOR_HOME/Malcolm" || exit 1'

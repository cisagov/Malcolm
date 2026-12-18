#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Checks on hedgehog-raspi/sensor_install.sh, which builds the Raspberry Pi image's root filesystem.

The script as a whole mounts filesystems and installs packages, so these tests take single shell
functions out of it and run those with bash.

The Malcolm tree the image gets comes from the appliance packager, which lists some of its files with
git (the installer's among them) and carries on when that fails. The build used to discard the
packager's output and never looked at what it made, so a problem there left the installer out of the
image without stopping the build.

The installer's GUI isn't used on a sensor, so the image leaves out its packages (python3-tk,
python3-pil, python3-pil.imagetk, and customtkinter and darkdetect from the ISO's pip requirements);
without them the installer uses its dialog or terminal interface.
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


def test_the_gui_pip_packages_are_left_out_and_the_rest_kept():
    requirements = (
        "certifi==2026.10.23\n"
        "cryptography==50.0.2\n"
        "customtkinter==6.0.0\n"
        "darkdetect==0.8.0\n"
        "CustomTkinter>=6\n"
        "python-dotenv==1.2.4\n"
        "urllib3==2.8.0"  # no newline at the end
    )
    result = run_function("sensor_pip_requirements", "/dev/stdin", stdin=requirements)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["certifi==2026.10.23", "cryptography==50.0.2", "python-dotenv==1.2.4", "urllib3==2.8.0"]


def test_the_iso_requirements_minus_the_gui_ones():
    iso_requirements = REPO_ROOT / "malcolm-iso" / "config" / "requirements.txt"
    result = run_function("sensor_pip_requirements", str(iso_requirements))
    kept = result.stdout.splitlines()
    expected = [line for line in iso_requirements.read_text().splitlines() if not line.lower().startswith(("customtkinter", "darkdetect"))]
    assert kept == expected
    assert any(line.startswith("cryptography") for line in kept)  # the installer needs it


def test_the_pip_hook_reads_the_requirements_through_the_filter():
    assert 'done < <(sensor_pip_requirements "/opt/requirements.txt")' in shell_function("install_hooks")


def test_the_gui_debian_packages_are_excluded():
    excluded = re.search(r"local -a excluded_deps=\((.*?)\)", shell_function("install_deps"), re.S).group(1).split()
    assert {"python3-tk", "python3-pil", "python3-pil.imagetk"} <= set(excluded)

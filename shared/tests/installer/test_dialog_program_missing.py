#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Without a working dialog program, there's no DUI, and everything else carries on.

malcolm_common sets up the dialog interface when it's imported. With python-dialog installed but
the dialog program missing (e.g., a Mac without Homebrew's dialog), pythondialog raised
ExecutableNotFound there, which wasn't caught, so every script importing malcolm_common failed,
the installer included, even with --non-interactive.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("dialog")  # python-dialog; without it, there's no program to look for

import scripts.install as install  # noqa: E402
import scripts.malcolm_common as malcolm_common  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("program", ["missing", "broken"])
def test_importing_malcolm_common_without_a_working_dialog_program(tmp_path, program):
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("MALCOLM_")}
    env["PATH"] = str(tmp_path)  # nothing else in it
    if program == "broken":
        # runs, but doesn't answer pythondialog's version query (UnableToRetrieveBackendVersion)
        (tmp_path / "dialog").write_text("#!/bin/sh\nexit 1\n")
        (tmp_path / "dialog").chmod(0o755)
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import scripts.malcolm_common as m; print('no dialog interface' if m.MainDialog is None else 'dialog interface')",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "no dialog interface" in result.stdout


def test_no_dui_without_the_dialog_program(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(malcolm_common, "MainDialog", None)
    assert install.python_dialog_available() is False
    assert malcolm_common.MainDialog is None


# The two checks below let pythondialog run a dialog program, which it does by forking; they run in a
#   fresh Python process, since forking this one (which earlier GUI tests can leave with threads
#   running) draws a DeprecationWarning from Python 3.12 on.
AVAILABILITY_AFTER_IMPORT = """
import scripts.install as install
import scripts.malcolm_common as malcolm_common
malcolm_common.MainDialog = None  # as if the dialog interface weren't set up when install imported it
available = install.python_dialog_available()
print(f"available={available} main_dialog={malcolm_common.MainDialog is not None}")
"""


def _availability_in_a_fresh_process(path):
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("MALCOLM_")}
    env["PATH"] = path
    result = subprocess.run(
        [sys.executable, "-c", AVAILABILITY_AFTER_IMPORT],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip().splitlines()[-1]


def test_no_dui_when_the_dialog_program_doesnt_work(tmp_path):
    # a dialog that runs but doesn't answer pythondialog's version query
    broken = tmp_path / "dialog"
    broken.write_text("#!/bin/sh\nexit 1\n")
    broken.chmod(0o755)
    assert _availability_in_a_fresh_process(f"{tmp_path}{os.pathsep}{os.environ.get('PATH', '')}") == (
        "available=False main_dialog=False"
    )


@pytest.mark.skipif(shutil.which("dialog") is None, reason="needs the dialog program")
def test_dui_available_when_dialog_is_set_up_after_import():
    # python_dialog_available reads MainDialog from the module after DialogInit sets it (a name
    #   imported from the module before then would still be None)
    assert _availability_in_a_fresh_process(os.environ.get("PATH", "")) == "available=True main_dialog=True"

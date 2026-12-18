#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A failed installation step fails the run: the installer exits 1.

The installation steps (filesystem, dependencies, Docker and Compose, ...) failing used to be logged
("Installation failed") with exit status 0, so an unattended install couldn't tell. A failed save or
provisioning step already exited 1.

Runs the real install.py (its main()) in a copy of scripts/ and config/, so nothing is written
into the repository, with what would change this system or need root replaced:
- the platform's run_installation (the installation steps), returning the given result
- run_container_provisioning, which would run Malcolm's containers
- the root check for a full installation (os.geteuid reports root; with run_installation replaced,
  nothing else that needs root runs)
Placeholder key files keep authentication's certificates from being made, to keep it quick.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

LAUNCHER = """
import os, sys
sys.path.insert(0, {root!r})
os.geteuid = lambda: 0
from scripts.installer.platforms import base
base.BaseInstaller.run_installation = lambda self, *args, **kwargs: {result}
import scripts.install as install
install.run_container_provisioning = lambda *args, **kwargs: []
sys.argv = [{install_py!r}] + sys.argv[1:]
install.main()
"""


@pytest.fixture
def malcolm_copy(tmp_path):
    root = tmp_path / "Malcolm"
    root.mkdir()
    shutil.copytree(REPO_ROOT / "scripts", root / "scripts", ignore=shutil.ignore_patterns("__pycache__"), symlinks=True)
    shutil.copytree(REPO_ROOT / "config", root / "config", ignore=shutil.ignore_patterns("*.env"))
    shutil.copy(REPO_ROOT / "docker-compose.yml", root / "docker-compose.yml")
    for placeholder in ("nginx/certs/key.pem", "logstash/certs/server.key", "filebeat/certs/client.key"):
        (root / placeholder).parent.mkdir(parents=True, exist_ok=True)
        (root / placeholder).touch()
    return root


def _run(root, installation_result, *mode):
    launcher = root / "launch.py"
    launcher.write_text(
        LAUNCHER.format(root=str(root), install_py=str(root / "scripts" / "install.py"), result=installation_result)
    )
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("MALCOLM_")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    config_dir = root / "config"
    result = subprocess.run(
        [
            sys.executable,
            str(launcher),
            *mode,
            "--non-interactive",
            "--defaults",
            "--skip-splash",
            "--environment-dir-input",
            str(config_dir),
            "--environment-dir-output",
            str(config_dir),
            "--compose-file",
            str(root / "docker-compose.yml"),
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    return result.returncode, result.stdout + result.stderr


@pytest.mark.parametrize(
    "mode, message",
    [
        ((), "Installation failed (see the messages above)"),
        (("--configure",), "The configuration was saved, but a step that followed failed"),
    ],
)
def test_a_failed_installation_step_fails_the_run(malcolm_copy, mode, message):
    returncode, output = _run(malcolm_copy, False, *mode)
    assert returncode == 1, output
    assert message in output, output


@pytest.mark.parametrize(
    "mode, message",
    [
        ((), "Installation completed successfully"),
        (("--configure",), "Configuration-only: installation steps skipped"),
    ],
)
def test_installation_steps_that_succeed_end_the_run_normally(malcolm_copy, mode, message):
    returncode, output = _run(malcolm_copy, True, *mode)
    assert returncode == 0, output
    assert message in output, output

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A save interrupted while certificates are being made leaves the .env and compose files matching.

The compose files hold settings too (restart policy, open ports, storage paths, Traefik, ...). They
used to be updated after authentication's certificates were made, so closing the terminal or pressing
Ctrl+C during that step left new .env files beside the old compose file, and the next run read the
compose file's old settings back and kept them. They're now updated right after the .env files.

Runs install.py in a copy of scripts/ and config/ (so nothing is written into the repository), with an
openssl ahead of the real one in PATH that hangs up on the installer (as closing its terminal would).
"""

import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.skipif(sys.platform.startswith('win'), reason='POSIX shell stub for openssl')


@pytest.fixture
def malcolm_copy(tmp_path):
    root = tmp_path / 'Malcolm'
    root.mkdir()
    shutil.copytree(REPO_ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'), symlinks=True)
    shutil.copytree(REPO_ROOT / 'config', root / 'config', ignore=shutil.ignore_patterns('*.env'))
    shutil.copy(REPO_ROOT / 'docker-compose.yml', root / 'docker-compose.yml')
    stub_dir = tmp_path / 'stub'
    stub_dir.mkdir()
    # the installer runs openssl itself, so the stub's parent is the installer
    (stub_dir / 'openssl').write_text('#!/bin/sh\nkill -HUP "$PPID"\nsleep 5\nexit 1\n')
    (stub_dir / 'openssl').chmod(0o755)
    return root, stub_dir


def test_a_save_interrupted_during_certificates_keeps_the_compose_file_in_step(malcolm_copy):
    root, stub_dir = malcolm_copy
    compose_file = root / 'docker-compose.yml'
    assert 'restart: "unless-stopped"' not in compose_file.read_text()
    settings = root / 'settings.json'
    # one setting kept in the .env files, one kept only in the compose file
    settings.write_text(
        json.dumps({'configuration': {'zeekIntelCronExpression': '0 3 * * *', 'malcolmRestartPolicy': 'unless-stopped'}})
    )
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('MALCOLM_')}
    env.update(PATH=f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}", PYTHONDONTWRITEBYTECODE='1')
    config_dir = root / 'config'
    result = subprocess.run(
        [
            sys.executable,
            str(root / 'scripts' / 'install.py'),
            '--configure',
            '--non-interactive',
            '--import-mc-file',
            str(settings),
            '--environment-dir-input',
            str(config_dir),
            '--environment-dir-output',
            str(config_dir),
            '--compose-file',
            str(compose_file),
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    output = result.stdout + result.stderr
    # the run was cut short while certificates were being made
    assert result.returncode == -signal.SIGHUP, output
    assert any('0 3 * * *' in path.read_text() for path in config_dir.glob('*.env')), output
    # and the compose file has the setting kept there
    assert 'restart: "unless-stopped"' in compose_file.read_text(), output

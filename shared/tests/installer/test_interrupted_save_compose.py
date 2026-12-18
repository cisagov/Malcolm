#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A save interrupted while certificates are being made leaves the .env and compose files matching,
and cleans up after itself.

The compose files hold settings too (restart policy, open ports, storage paths, Traefik, ...). They
used to be updated after authentication's certificates were made, so closing the terminal or pressing
Ctrl+C during that step left new .env files beside the old compose file, and the next run read the
compose file's old settings back and kept them. They're now updated right after the .env files.

SIGHUP (the terminal closed) and SIGTERM used to kill the installer outright, leaving the staging
directory the certificate was being made in. They now end it the way Ctrl+C does, with exit status
128 plus the signal's number.

Runs install.py in a copy of scripts/ and config/ (so nothing is written into the repository), with an
openssl ahead of the real one in PATH that sends the signal to the installer.
"""

import json
import os
import re
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

pytestmark = pytest.mark.skipif(sys.platform.startswith('win'), reason='POSIX shell stub for openssl')


@pytest.fixture(params=['HUP', 'TERM'])
def malcolm_copy(tmp_path, request):
    root = tmp_path / 'Malcolm'
    root.mkdir()
    shutil.copytree(REPO_ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'), symlinks=True)
    shutil.copytree(REPO_ROOT / 'config', root / 'config', ignore=shutil.ignore_patterns('*.env'))
    # the checkout may have been configured already (e.g., Malcolm-Test configures it before running
    #   these tests), so start the copy from a known restart policy, which the test then changes
    compose = (REPO_ROOT / 'docker-compose.yml').read_text()
    (root / 'docker-compose.yml').write_text(re.sub(r'^(\s*restart:\s*).*$', r'\1"no"', compose, flags=re.M))
    stub_dir = tmp_path / 'stub'
    stub_dir.mkdir()
    # the installer runs openssl itself, so the stub's parent is the installer; the stub is run in
    #   the staging directory its files would be made in
    (stub_dir / 'openssl').write_text(f'#!/bin/sh\nkill -{request.param} "$PPID"\nsleep 5\nexit 1\n')
    (stub_dir / 'openssl').chmod(0o755)
    return root, stub_dir, getattr(signal, f'SIG{request.param}')


def test_a_save_interrupted_during_certificates_keeps_the_compose_file_in_step(malcolm_copy):
    root, stub_dir, signum = malcolm_copy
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
    # the run was cut short while certificates were being made, ending as Ctrl+C would
    assert result.returncode == 128 + signum, output
    assert 'Traceback' not in output, output
    if signum == signal.SIGTERM:
        assert 'Installation stopped (SIGTERM)' in output, output
    assert any('0 3 * * *' in path.read_text() for path in config_dir.glob('*.env')), output
    # the compose file has the setting kept there
    assert 'restart: "unless-stopped"' in compose_file.read_text(), output
    # and nothing it was in the middle of is left behind
    assert not list(root.rglob('.certs-*')), output
    assert not list(config_dir.glob('.staging-*')), output

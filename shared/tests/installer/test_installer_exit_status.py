#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""install.py's exit status reflects the authentication files it couldn't create.

Runs install.py in a copy of scripts/ and config/ (so nothing is written into the repository), with
an openssl that always fails ahead of the real one in PATH.
"""

import os
import shutil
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
    (stub_dir / 'openssl').write_text('#!/bin/sh\nexit 1\n')
    (stub_dir / 'openssl').chmod(0o755)
    return root, stub_dir


def test_a_failed_provisioning_step_fails_the_run(malcolm_copy):
    root, stub_dir = malcolm_copy
    env = dict(os.environ, PATH=f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}", PYTHONDONTWRITEBYTECODE='1')
    result = subprocess.run(
        [sys.executable, str(root / 'scripts' / 'install.py'), '--configure', '--defaults', '--non-interactive'],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1, output
    # the configuration itself was saved, and the message says which steps to finish
    assert (root / 'config' / 'auth-common.env').is_file()
    assert 'The configuration was saved, but these steps failed' in output
    assert 'self-signed HTTPS certificate' in output and 'log forwarder certificates' in output
    assert './scripts/auth_setup' in output

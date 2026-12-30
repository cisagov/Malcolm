#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A configuration-only run (--configure, --auth) leaves a Malcolm tarball or images archive alone.

With an archive found next to the installer (e.g., one built in a development checkout), a
non-interactive run used to take it and handle it instead of configuring: a --configure --dry-run
export exported nothing (and exited 0), and a --configure import started loading the images.

These run install.py in a copy of scripts/ and config/, so nothing is written into the repository.
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def malcolm_copy(tmp_path):
    root = tmp_path / 'Malcolm'
    root.mkdir()
    shutil.copytree(REPO_ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'), symlinks=True)
    shutil.copytree(REPO_ROOT / 'config', root / 'config', ignore=shutil.ignore_patterns('*.env'))
    shutil.copy(REPO_ROOT / 'docker-compose.yml', root / 'docker-compose.yml')
    # certificates are already there (placeholders), so provisioning doesn't spend its time on OpenSSL
    for relative in ('nginx/certs/key.pem', 'logstash/certs/server.key', 'filebeat/certs/client.key'):
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text('placeholder\n')
    # an images archive next to the installer, as a development build leaves one
    content = tmp_path / 'image.txt'
    content.write_text('not really an image\n')
    with tarfile.open(root / 'malcolm_20261215_193231_55b1a9819_images.tar.xz', 'w:xz') as archive:
        archive.add(content, arcname='image.txt')
    return root


def _install(root, *args):
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('MALCOLM_')}
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    result = subprocess.run(
        [sys.executable, str(root / 'scripts' / 'install.py'), '--non-interactive', '--compose-file']
        + [str(root / 'docker-compose.yml'), '--environment-dir-output', str(root / 'config'), *args],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=240,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    return output


def test_configure_exports_and_imports_with_an_archive_present(malcolm_copy, tmp_path):
    root = malcolm_copy
    settings_file = tmp_path / 'config.json'

    output = _install(
        root, '--configure', '--dry-run', '--defaults', '--settings-scope', 'config',
        '--export-malcolm-config-file', str(settings_file),
    )
    assert 'image archive' not in output, output
    assert json.loads(settings_file.read_text())['configuration'], output

    output = _install(root, '--configure', '--settings-scope', 'config', '--import-malcolm-config-file', str(settings_file))
    assert 'Loading container images' not in output, output
    assert (root / 'config' / 'auth-common.env').is_file(), output


def test_a_named_archive_is_ignored_with_a_warning(malcolm_copy):
    root = malcolm_copy
    archive = root / 'malcolm_20261215_193231_55b1a9819_images.tar.xz'
    output = _install(root, '--configure', '--defaults', '--image-file', str(archive))
    assert 'Loading container images' not in output, output
    assert f'Ignoring {archive.name}' in output, output
    assert (root / 'config' / 'auth-common.env').is_file(), output

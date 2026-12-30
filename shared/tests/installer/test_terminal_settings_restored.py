#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The installer puts the terminal's settings back when it ends.

dialog changes the terminal's settings while it shows a box. Stopped by Ctrl+C (or ended because the
installer ended on a signal), it left them changed, so the log the terminal UIs hold back until the
end came out stair-stepped, and so did everything after it in that terminal.
"""

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

termios = pytest.importorskip('termios')
import fcntl  # noqa: E402  (POSIX, like termios)
import pty  # noqa: E402

import scripts.install as install  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]


class _TtyStdin:
    def __init__(self, fd):
        self._fd = fd

    def isatty(self):
        return True

    def fileno(self):
        return self._fd


@pytest.fixture
def terminal(monkeypatch):
    """A pseudo-terminal standing in for the installer's stdin."""
    controller, terminal_fd = pty.openpty()
    monkeypatch.setattr(sys, 'stdin', _TtyStdin(terminal_fd))
    yield terminal_fd
    for fd in (controller, terminal_fd):
        try:
            os.close(fd)
        except OSError:
            pass


def _without_output_processing(fd):
    attributes = termios.tcgetattr(fd)
    attributes[1] &= ~termios.OPOST
    termios.tcsetattr(fd, termios.TCSANOW, attributes)


def test_changed_settings_are_put_back(terminal):
    before = termios.tcgetattr(terminal)
    saved = install._save_terminal_settings()
    _without_output_processing(terminal)
    assert termios.tcgetattr(terminal) != before

    install._restore_terminal_settings(saved)
    assert termios.tcgetattr(terminal) == before


def test_unchanged_settings_are_left_alone(terminal, monkeypatch):
    # setting them from the background would stop the installer (SIGTTOU), so it doesn't when it
    #   has no reason to
    saved = install._save_terminal_settings()

    def must_not_be_called(*args):
        raise AssertionError('tcsetattr called with nothing to restore')

    monkeypatch.setattr(termios, 'tcsetattr', must_not_be_called)
    install._restore_terminal_settings(saved)


def test_nothing_to_do_without_a_terminal(monkeypatch, terminal):
    saved = install._save_terminal_settings()
    os.close(terminal)  # e.g., the terminal was closed
    install._restore_terminal_settings(saved)
    install._restore_terminal_settings(None)

    monkeypatch.setattr(sys, 'stdin', None)
    assert install._save_terminal_settings() is None


@pytest.fixture
def malcolm_copy(tmp_path):
    pytest.importorskip('dialog')  # pythondialog, for the DUI
    root = tmp_path / 'Malcolm'
    root.mkdir()
    shutil.copytree(REPO_ROOT / 'scripts', root / 'scripts', ignore=shutil.ignore_patterns('__pycache__'), symlinks=True)
    shutil.copytree(REPO_ROOT / 'config', root / 'config', ignore=shutil.ignore_patterns('*.env'))
    shutil.copy(REPO_ROOT / 'docker-compose.yml', root / 'docker-compose.yml')
    stub_dir = tmp_path / 'stub'
    stub_dir.mkdir()
    marker = tmp_path / 'dialog-interrupted'
    # a dialog that answers pythondialog's version query as dialog does (on the descriptor given by
    #   --output-fd, or stderr), and once it's asked to show something, does what dialog does when
    #   Ctrl+C comes while it's showing a box: the terminal is left changed and the process group
    #   gets SIGINT
    (stub_dir / 'dialog').write_text(
        '#!/bin/sh\n'
        'out=2\n'
        'while [ $# -gt 0 ]; do\n'
        '  case "$1" in\n'
        '    --output-fd) out="$2"; shift ;;\n'
        '    --stdout) out=1 ;;\n'
        '    --print-version) eval "echo \'Version: 1.3-20240101\' >&$out"; exit 0 ;;\n'
        '  esac\n'
        '  shift\n'
        'done\n'
        f'touch "{marker}"\n'
        'stty -opost < /dev/tty\n'
        'kill -INT 0\n'
        'sleep 5\n'
    )
    (stub_dir / 'dialog').chmod(0o755)
    return root, stub_dir, marker


def _make_controlling_terminal():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def test_dui_interrupted_while_dialog_is_showing_puts_the_terminal_back(malcolm_copy):
    root, stub_dir, marker = malcolm_copy
    controller, terminal_fd = pty.openpty()
    before = termios.tcgetattr(terminal_fd)
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith('MALCOLM_')}
    env.update(PATH=f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}", PYTHONDONTWRITEBYTECODE='1', TERM='xterm')
    config_dir = root / 'config'
    process = subprocess.Popen(
        [
            sys.executable,
            str(root / 'scripts' / 'install.py'),
            '--dui',
            '--configure',
            '--skip-splash',
            '--environment-dir-input',
            str(config_dir),
            '--environment-dir-output',
            str(config_dir),
            '--compose-file',
            str(root / 'docker-compose.yml'),
        ],
        cwd=root,
        env=env,
        stdin=terminal_fd,
        stdout=terminal_fd,
        stderr=terminal_fd,
        start_new_session=True,
        preexec_fn=_make_controlling_terminal,
    )
    os.set_blocking(controller, False)
    output = b''

    def read_what_is_there():
        nonlocal output
        while True:
            try:
                chunk = os.read(controller, 65536)
            except (BlockingIOError, OSError):
                return
            if not chunk:
                return
            output += chunk

    deadline = time.time() + 120
    try:
        while process.poll() is None and time.time() < deadline:
            # keep reading, so the installer never blocks writing to the terminal
            read_what_is_there()
            time.sleep(0.05)
        read_what_is_there()  # what it wrote just before it ended
        assert process.poll() is not None, output.decode(errors='replace')
        after = termios.tcgetattr(terminal_fd)
    finally:
        if process.poll() is None:
            process.kill()
        os.close(controller)
        os.close(terminal_fd)
    text = output.decode(errors='replace')
    # dialog was asked to show something, and was interrupted...
    assert marker.exists(), text
    # ...and the terminal's settings are what they were before the installer ran
    assert after == before, text

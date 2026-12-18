#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Per-user GUI preferences: where the file lives on each platform and under sudo, and that
saving and loading round-trip without ever failing the GUI."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts.installer.ui.gui import gui_preferences as prefs


@pytest.fixture
def unix_user(monkeypatch, tmp_path):
    """A non-root Linux user whose home is tmp_path/home."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(prefs.sys, "platform", "linux")
    monkeypatch.setattr(prefs.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.delenv("SUDO_USER", raising=False)
    return home


def test_linux_defaults_to_dot_config(unix_user):
    assert prefs.preferences_path() == unix_user / ".config" / "malcolm" / "installer-gui.json"


def test_linux_honors_xdg_config_home(unix_user, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert prefs.preferences_dir() == tmp_path / "xdg" / "malcolm"


def test_macos_uses_application_support(unix_user, monkeypatch):
    monkeypatch.setattr(prefs.sys, "platform", "darwin")
    assert prefs.preferences_dir() == unix_user / "Library" / "Application Support" / "Malcolm"


def test_windows_uses_appdata(monkeypatch, tmp_path):
    monkeypatch.setattr(prefs.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    assert prefs.preferences_dir() == tmp_path / "Roaming" / "Malcolm"
    monkeypatch.delenv("APPDATA")
    assert prefs.preferences_dir() is None
    assert prefs.save_appearance_mode("dark") is False  # nowhere to save: no error, just not saved


def test_round_trip_keeps_other_preferences(unix_user):
    assert prefs.saved_appearance_mode() == "system"  # nothing saved yet
    assert prefs.save_preference("window_size", [1000, 800])
    assert prefs.save_appearance_mode("dark")
    assert prefs.saved_appearance_mode() == "dark"
    assert prefs.load_preferences() == {"appearance_mode": "dark", "window_size": [1000, 800]}
    assert prefs.save_appearance_mode("purple") is False
    assert prefs.saved_appearance_mode() == "dark"


@pytest.mark.parametrize("content", ["not json", "[1, 2]", '{"appearance_mode": "plaid"}'])
def test_bad_file_falls_back_to_following_the_system(unix_user, content):
    path = prefs.preferences_path()
    path.parent.mkdir(parents=True)
    path.write_text(content)
    assert prefs.saved_appearance_mode() == "system"
    assert prefs.save_appearance_mode("light")  # and it can be overwritten
    assert json.loads(path.read_text())["appearance_mode"] == "light"


def test_under_sudo_the_invoking_users_directory_is_used_and_owned_by_them(monkeypatch, tmp_path):
    user_home = tmp_path / "seth"
    user_home.mkdir()
    monkeypatch.setattr(prefs.sys, "platform", "linux")
    monkeypatch.setattr(prefs.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "root"))
    monkeypatch.setenv("SUDO_USER", "seth")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "root" / ".config"))  # root's, ignored
    import pwd

    monkeypatch.setattr(pwd, "getpwnam", lambda name: SimpleNamespace(pw_dir=str(user_home), pw_uid=1000, pw_gid=1000))
    chowned = []
    monkeypatch.setattr(prefs.os, "chown", lambda path, uid, gid: chowned.append((Path(path), uid, gid)))

    assert prefs.preferences_dir() == user_home / ".config" / "malcolm"
    assert prefs.save_appearance_mode("dark")
    assert (user_home / ".config", 1000, 1000) in chowned
    assert (user_home / ".config" / "malcolm", 1000, 1000) in chowned
    assert (user_home / ".config" / "malcolm" / "installer-gui.json", 1000, 1000) in chowned

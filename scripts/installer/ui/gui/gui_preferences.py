#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Per-user preferences for the GUI installer (currently its light/dark appearance).

These belong to the person running the installer, not to the Malcolm installation, so they're
kept in a small JSON file in the user's configuration directory rather than in Malcolm's .env
or compose files:

  Linux and other Unix-likes: $XDG_CONFIG_HOME/malcolm/installer-gui.json
                              (~/.config/malcolm/installer-gui.json)
  macOS:                      ~/Library/Application Support/Malcolm/installer-gui.json
  Windows:                    %APPDATA%\\Malcolm\\installer-gui.json

When the installer runs under sudo, the invoking user's directory is used (and the file is owned
by them), not root's. Anything that goes wrong reading or writing the file is ignored: the GUI
just uses its defaults. Nothing here imports tkinter.
"""

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

PREFERENCES_FILE_NAME = "installer-gui.json"

KEY_APPEARANCE_MODE = "appearance_mode"
APPEARANCE_MODES = ("system", "light", "dark")


def _sudo_user() -> Optional[Tuple[Path, int, int]]:
    """(home, uid, gid) of the user who ran the installer with sudo, or None if not under sudo."""
    if sys.platform.startswith("win") or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return None
    name = os.environ.get("SUDO_USER")
    if not name or name == "root":
        return None
    try:
        import pwd

        entry = pwd.getpwnam(name)
        return Path(entry.pw_dir), entry.pw_uid, entry.pw_gid
    except Exception:
        return None


def preferences_dir() -> Optional[Path]:
    """The directory the preferences file lives in, for this platform and user (None if unknown)."""
    sudo_user = _sudo_user()
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA")
        return Path(appdata) / "Malcolm" if appdata else None
    home = sudo_user[0] if sudo_user else Path(os.path.expanduser("~"))
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "Malcolm"
    # XDG; under sudo the variable (if it survived) is likely root's, so use the user's default
    xdg = None if sudo_user else os.environ.get("XDG_CONFIG_HOME")
    return (Path(xdg) if xdg else home / ".config") / "malcolm"


def preferences_path() -> Optional[Path]:
    directory = preferences_dir()
    return directory / PREFERENCES_FILE_NAME if directory else None


def load_preferences() -> Dict[str, Any]:
    """The saved preferences ({} if there are none or the file can't be read)."""
    path = preferences_path()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_preference(key: str, value: Any) -> bool:
    """Save one preference, keeping the others. Returns True if it was written."""
    path = preferences_path()
    if path is None:
        return False
    try:
        preferences = load_preferences()
        preferences[key] = value
        sudo_user = _sudo_user()
        created = _make_dirs(path.parent)
        fd, temp_name = tempfile.mkstemp(prefix=".installer-gui.", suffix=".json", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(preferences, f, indent=2, sort_keys=True)
                f.write("\n")
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise
        if sudo_user:
            _, uid, gid = sudo_user
            for owned in [*created, path]:
                try:
                    os.chown(owned, uid, gid)
                except OSError:
                    pass
        return True
    except Exception:
        return False


def _make_dirs(directory: Path) -> list:
    """Create directory and any missing parents; returns the ones created (outermost first)."""
    missing = []
    current = directory
    while not current.exists():
        missing.append(current)
        if current.parent == current:
            break
        current = current.parent
    created = []
    for path in reversed(missing):
        path.mkdir(exist_ok=True)
        created.append(path)
    return created


def saved_appearance_mode() -> str:
    """The saved light/dark choice, or "system" (follow the desktop) if none is saved."""
    mode = load_preferences().get(KEY_APPEARANCE_MODE)
    return mode if mode in APPEARANCE_MODES else "system"


def save_appearance_mode(mode: str) -> bool:
    return (mode in APPEARANCE_MODES) and save_preference(KEY_APPEARANCE_MODE, mode)

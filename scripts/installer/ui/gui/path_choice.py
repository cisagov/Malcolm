#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Choosing a new folder to install into (the GUI's installation path dialog).

The installation folder must not exist yet (the tarball is extracted into a folder the installer
creates), so a directory picker can't choose it directly. Browse picks the folder to create it
in, and keeps the new folder's name. Nothing here imports tkinter.
"""

import os
from typing import Optional

DEFAULT_FOLDER_NAME = "malcolm"


def nearest_existing_directory(path: str) -> str:
    """path itself if it's a directory, else its closest existing ancestor (else the home directory)."""
    candidate = os.path.abspath(os.path.expanduser(path or ""))
    while candidate and not os.path.isdir(candidate):
        parent = os.path.dirname(candidate)
        if parent == candidate:
            break
        candidate = parent
    return candidate if os.path.isdir(candidate) else os.path.expanduser("~")


def path_after_browsing(chosen_parent: str, current_path: str) -> str:
    """The installation path after Browse: the new folder (current_path's name) inside chosen_parent."""
    text = (current_path or "").strip()
    name = os.path.basename(os.path.normpath(text)) if text else ""
    if name in ("", ".", ".."):
        name = DEFAULT_FOLDER_NAME
    return os.path.join(chosen_parent, name)


def new_directory_problem(path: str) -> Optional[str]:
    """Why path can't be the new installation folder, or None if it can."""
    text = (path or "").strip()
    if not text:
        return "Enter the folder to install Malcolm into."
    full = os.path.abspath(os.path.expanduser(text))
    if os.path.exists(full):
        return "That already exists. Choose a folder that doesn't exist yet; the installer creates it."
    return None

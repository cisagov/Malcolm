#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Choosing where to install Malcolm: a folder that doesn't exist yet."""

import os

from scripts.installer.ui.gui.path_choice import (
    nearest_existing_directory,
    new_directory_problem,
    path_after_browsing,
)
from scripts.installer.utils import artifact_utils


def test_nearest_existing_directory(tmp_path):
    assert nearest_existing_directory(str(tmp_path / "a" / "b" / "malcolm")) == str(tmp_path)
    assert nearest_existing_directory(str(tmp_path)) == str(tmp_path)


def test_browsing_keeps_the_new_folders_name(tmp_path):
    assert path_after_browsing("/opt", "/home/vagrant/tmp/malcolm") == "/opt/malcolm"
    assert path_after_browsing("/opt", "/home/vagrant/malcolm-test/") == "/opt/malcolm-test"
    assert path_after_browsing("/opt", "") == "/opt/malcolm"


def test_new_directory_problem(tmp_path):
    assert new_directory_problem(str(tmp_path / "malcolm")) is None
    assert new_directory_problem(str(tmp_path / "deeper" / "malcolm")) is None  # parents get created
    assert "already exists" in new_directory_problem(str(tmp_path))
    assert new_directory_problem("   ")


def test_install_path_prompt_uses_ask_new_directory():
    class UI:
        asked = []

        def ask_new_directory(self, prompt, default):
            self.asked.append((prompt, default))
            return "/opt/malcolm"

    ui = UI()
    assert artifact_utils._ask_install_path(ui, "/home/vagrant/tmp/malcolm") == "/opt/malcolm"
    assert ui.asked == [("Enter installation path for Malcolm", "/home/vagrant/tmp/malcolm")]


def test_blank_answer_keeps_the_default():
    class UI:
        def ask_new_directory(self, prompt, default):
            return ""

    assert artifact_utils._ask_install_path(UI(), "/home/vagrant/tmp/malcolm") == "/home/vagrant/tmp/malcolm"


def test_terminal_uis_ask_as_text_showing_the_default(monkeypatch):
    from scripts.installer.ui.tui.tui_installer_ui import TUIInstallerUI

    ui = TUIInstallerUI()
    asked = []
    monkeypatch.setattr(ui, "ask_string", lambda prompt, default="", **k: asked.append((prompt, default)) or default)
    assert ui.ask_new_directory("Enter installation path for Malcolm", "/x/malcolm") == "/x/malcolm"
    assert asked == [("Enter installation path for Malcolm [/x/malcolm]", "/x/malcolm")]

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The GUI's startup "Load Existing Settings?" dialog decides which .env files to load; install.py
loads them with every other source in one bulk load (load_configuration_sources), as the TUI/DUI
path does. Settings are read from the input directory and always saved to the output directory.

This exercises the dialog's decision logic without a display: when the GUI libraries aren't
installed, stand-ins are put in place just for the import.
"""

import importlib
import sys
import types

import pytest


def _stand_in_module(name):
    module = types.ModuleType(name)
    module.__getattr__ = lambda attr: type(attr, (), {})  # any class/attribute the import touches
    return module


@pytest.fixture
def ingest_module(monkeypatch):
    for name in ("customtkinter", "tkinter", "tkinter.filedialog"):
        try:
            importlib.import_module(name)
        except Exception:
            monkeypatch.setitem(sys.modules, name, _stand_in_module(name))
    if "tkinter.filedialog" in sys.modules and not hasattr(sys.modules["tkinter"], "filedialog"):
        monkeypatch.setattr(sys.modules["tkinter"], "filedialog", sys.modules["tkinter.filedialog"], raising=False)
    for name in ("scripts.installer.ui.gui.components.dialog", "scripts.installer.ui.gui.dialogs.config_ingest_dialog"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    module = importlib.import_module("scripts.installer.ui.gui.dialogs.config_ingest_dialog")
    shown = []
    monkeypatch.setattr(module, "show_message_dialog", lambda *a, **k: shown.append(a[1] if len(a) > 1 else k))
    module._shown_messages = shown
    yield module
    for name in ("scripts.installer.ui.gui.components.dialog", "scripts.installer.ui.gui.dialogs.config_ingest_dialog"):
        sys.modules.pop(name, None)


def _settings_dir(path, with_env=True):
    path.mkdir(parents=True, exist_ok=True)
    (path / "netbox-common.env.example").write_text("NETBOX_MODE=disabled\n")
    if with_env:
        (path / "netbox-common.env").write_text("NETBOX_MODE=remote\n")
    return str(path)


def test_env_files_skip_templates(ingest_module, tmp_path):
    _settings_dir(tmp_path)
    (tmp_path / "zeek.env").write_text("")
    assert ingest_module.env_files_in(str(tmp_path)) == ["netbox-common.env", "zeek.env"]
    assert ingest_module.env_files_in(str(tmp_path / "missing")) == []


def test_prompt_kind(ingest_module, tmp_path):
    default_dir = _settings_dir(tmp_path / "Malcolm" / "config", with_env=False)
    other = _settings_dir(tmp_path / "other", with_env=False)
    # a first install in the default directory starts from defaults without asking, like the TUI
    assert ingest_module.settings_prompt_kind(default_dir, default_dir) is None
    # a directory given on the command line with nothing in it gets told so
    assert ingest_module.settings_prompt_kind(other, default_dir) == ingest_module.PROMPT_NOT_FOUND
    # saved settings are offered wherever they are
    _settings_dir(tmp_path / "Malcolm" / "config")
    assert ingest_module.settings_prompt_kind(default_dir, default_dir) == ingest_module.PROMPT_FOUND


def test_load_and_start_over(ingest_module, tmp_path):
    settings = _settings_dir(tmp_path)
    dialog = ingest_module.LoadSettingsDialog(None, settings, settings)
    assert dialog.result is None
    dialog.choose_load()
    assert dialog.result == (True, settings)
    dialog.choose_defaults()
    assert dialog.result == (True, None)
    dialog.choose_cancel()
    assert dialog.result == (False, None)


@pytest.mark.parametrize("confirmed", [True, False])
def test_copy_settings_from_another_directory_is_input_only(ingest_module, monkeypatch, tmp_path, confirmed):
    settings = _settings_dir(tmp_path / "Malcolm" / "config")
    other = _settings_dir(tmp_path / "old-Malcolm" / "config")
    asked = []
    monkeypatch.setattr(ingest_module, "show_confirmation_dialog", lambda *a, **k: asked.append(a[1]) or confirmed)

    dialog = ingest_module.LoadSettingsDialog(None, settings, settings)
    assert dialog.choose_copy_from(other) is confirmed
    # the confirmation says where they come from and where they're saved
    assert other in asked[0] and settings in asked[0]
    assert dialog.result == ((True, other) if confirmed else None)
    assert dialog.output_dir == settings


@pytest.mark.parametrize("make_source", [lambda p: str(p / "missing"), lambda p: _settings_dir(p / "empty", with_env=False)])
def test_copy_from_a_directory_without_settings_is_refused(ingest_module, monkeypatch, tmp_path, make_source):
    settings = _settings_dir(tmp_path / "config")
    monkeypatch.setattr(ingest_module, "show_confirmation_dialog", lambda *a, **k: pytest.fail("shouldn't ask"))
    dialog = ingest_module.LoadSettingsDialog(None, settings, settings)
    assert dialog.choose_copy_from(make_source(tmp_path)) is False
    assert dialog.result is None
    assert ingest_module._shown_messages


def test_cancelled_picker_leaves_the_dialog_open(ingest_module, tmp_path):
    settings = _settings_dir(tmp_path)
    dialog = ingest_module.LoadSettingsDialog(None, settings, settings)
    assert dialog.choose_copy_from("") is False
    assert dialog.result is None


def test_dialog_text_names_the_save_directory_when_it_differs(ingest_module, tmp_path):
    settings_in = _settings_dir(tmp_path / "in")
    settings_out = _settings_dir(tmp_path / "out", with_env=False)
    heading, body = ingest_module.LoadSettingsDialog(None, settings_in, settings_out)._text()
    assert heading == "Load Existing Settings?"
    assert settings_in in body and settings_out in body
    _, same_body = ingest_module.LoadSettingsDialog(None, settings_in, settings_in)._text()
    assert "saved to" not in same_body
    not_found_heading, _ = ingest_module.LoadSettingsDialog(
        None, settings_out, settings_out, ingest_module.PROMPT_NOT_FOUND
    )._text()
    assert not_found_heading == "No Saved Settings Found"


def test_install_skips_the_gui_when_there_is_nothing_to_ask(ingest_module, monkeypatch, tmp_path):
    """A first install in the default directory: no dialog, no Tk root, start from defaults."""
    import scripts.install as install

    settings = _settings_dir(tmp_path / "config", with_env=False)
    monkeypatch.setattr(install, "get_default_config_dir", lambda: settings)
    dirs = install.InstallerDirs(input_dir=settings, output_dir=settings)
    assert install.handle_config_directories_gui_mode(dirs) == (True, None)

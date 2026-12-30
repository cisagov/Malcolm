#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The GUI asks for the Run Profile up front only when no configuration source supplied it, and
widget observers drop themselves once their widget is destroyed (so the window can be rebuilt
when the profile changes)."""

import shutil
from pathlib import Path

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.core.profile_scope import profile_was_chosen
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.ui.gui.model_binding import observe_visibility_while_alive, observe_while_alive
from scripts.malcolm_constants import PROFILE_HEDGEHOG

CONFIG_TEMPLATES = Path(__file__).resolve().parents[3] / "config"


def _env_dir(tmp_path, profile):
    for template in CONFIG_TEMPLATES.glob("*.env.example"):
        shutil.copy(template, tmp_path / template.name[: -len(".example")])
    process_env = tmp_path / "process.env"
    lines = [
        f"MALCOLM_PROFILE={profile}" if line.startswith("MALCOLM_PROFILE=") else line
        for line in process_env.read_text().splitlines()
    ]
    process_env.write_text("\n".join(lines) + "\n")
    return str(tmp_path)


def test_fresh_configuration_has_no_chosen_profile():
    assert profile_was_chosen(MalcolmConfig()) is False


def test_profile_from_env_files_counts_as_chosen(tmp_path):
    cfg = MalcolmConfig()
    with cfg.bulk_load():
        cfg.load_from_env_files(_env_dir(tmp_path, PROFILE_HEDGEHOG))
    assert cfg.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE) == PROFILE_HEDGEHOG
    assert profile_was_chosen(cfg) is True


def test_a_store_without_load_tracking_has_no_chosen_profile():
    assert profile_was_chosen(object()) is False


class _FakeWidget:
    def __init__(self):
        self.alive = True

    def winfo_exists(self):
        if not self.alive:
            raise RuntimeError("invalid command name")  # what Tk does once the app is gone
        return 1


def test_observer_drops_itself_once_its_widget_is_gone():
    cfg = MalcolmConfig()
    widget = _FakeWidget()
    seen = []
    wrapper = observe_while_alive(cfg, "lsWorkers", widget, seen.append)

    cfg.set_value("lsWorkers", 2)
    assert seen == [2]

    widget.alive = False
    cfg.set_value("lsWorkers", 3)  # must not raise or call into the dead widget
    assert seen == [2]
    assert wrapper not in cfg._observers.get("lsWorkers", [])


def test_visibility_observer_drops_itself_once_its_widget_is_gone():
    cfg = MalcolmConfig()
    widget = _FakeWidget()
    seen = []
    wrapper = observe_visibility_while_alive(cfg, "indexManagementReplicas", widget, seen.append)

    cfg.set_value("indexManagementPolicy", True)
    assert seen == [True]

    widget.alive = False
    cfg.set_value("indexManagementPolicy", False)
    assert seen == [True]
    assert wrapper not in cfg._visibility_listeners.get("indexManagementReplicas", [])

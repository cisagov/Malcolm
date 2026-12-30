#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""On Linux, one setting (Docker Installation Method) decides how Docker gets installed if it's
missing; it replaced installDockerIfMissing/tryDockerRepository/tryDockerConvenienceScript,
which older settings files still have."""

import json
import os
from unittest.mock import patch

import pytest

from scripts.installer.configs.constants.enums import (
    ControlFlow,
    DockerInstallMethod,
    docker_install_method_from_legacy,
)
from scripts.installer.configs.constants.installation_item_keys import (
    KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD,
    KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING,
    LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT,
    LEGACY_KEY_TRY_DOCKER_REPOSITORY,
)
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.utils.settings_file_handler import SettingsFileHandler


@pytest.mark.parametrize(
    "install_if_missing, repository, script, expected",
    [
        (None, None, None, DockerInstallMethod.REPOSITORY),  # the old defaults
        (True, True, False, DockerInstallMethod.REPOSITORY),
        (True, True, True, DockerInstallMethod.REPOSITORY_THEN_CONVENIENCE_SCRIPT),
        (True, False, True, DockerInstallMethod.CONVENIENCE_SCRIPT),
        (True, False, False, DockerInstallMethod.SKIP),
        (False, True, True, DockerInstallMethod.SKIP),
        ("false", "true", "true", DockerInstallMethod.SKIP),
        ("yes", "no", "yes", DockerInstallMethod.CONVENIENCE_SCRIPT),
    ],
)
def test_legacy_settings_translation(install_if_missing, repository, script, expected):
    assert docker_install_method_from_legacy(install_if_missing, repository, script) is expected


def _linux_context():
    context = InstallContext()
    context.initialize_for_platform("linux")
    return context


def test_linux_has_one_docker_installation_setting():
    context = _linux_context()
    assert KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING not in context.items
    assert LEGACY_KEY_TRY_DOCKER_REPOSITORY not in context.items
    assert LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT not in context.items
    item = context.items[KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD]
    assert [value for value, _label in item.choices] == [m.value for m in DockerInstallMethod]
    assert all(label for _value, label in item.choices)
    assert context.docker_install_method is DockerInstallMethod.REPOSITORY


def test_macos_keeps_install_docker_if_missing():
    context = InstallContext()
    context.initialize_for_platform("macos")
    assert KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING in context.items


@pytest.mark.parametrize(
    "legacy, expected",
    [
        (
            {KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING: True, LEGACY_KEY_TRY_DOCKER_REPOSITORY: True,
             LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT: True},
            DockerInstallMethod.REPOSITORY_THEN_CONVENIENCE_SCRIPT,
        ),
        ({KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING: False}, DockerInstallMethod.SKIP),
    ],
)
def test_older_settings_files_load_as_the_equivalent_method(tmp_path, legacy, expected):
    path = os.path.join(tmp_path, "settings.json")
    SettingsFileHandler(MalcolmConfig(), _linux_context()).save_to_file(path, file_format="json")
    with open(path) as f:
        data = json.load(f)
    # an older file: the old settings, plus a dockerInstallMethod the installer never read
    data["installation"].update(legacy)
    data["installation"][KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD] = "repository"
    with open(path, "w") as f:
        json.dump(data, f)

    context = _linux_context()
    SettingsFileHandler(MalcolmConfig(), context).load_from_file(path)
    assert context.docker_install_method is expected


def test_new_settings_files_round_trip(tmp_path):
    path = os.path.join(tmp_path, "settings.json")
    context = _linux_context()
    context.set_item_value(KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD, "convenience_script")
    SettingsFileHandler(MalcolmConfig(), context).save_to_file(path, file_format="json")
    with open(path) as f:
        installation = json.load(f)["installation"]
    assert installation[KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD] == "convenience_script"
    assert LEGACY_KEY_TRY_DOCKER_REPOSITORY not in installation

    loaded = _linux_context()
    SettingsFileHandler(MalcolmConfig(), loaded).load_from_file(path)
    assert loaded.docker_install_method is DockerInstallMethod.CONVENIENCE_SCRIPT


@pytest.mark.parametrize(
    "method, repo_ok, expected_calls, expected_result",
    [
        ("repository", True, ["repo"], True),
        ("repository", False, ["repo"], False),
        ("repository_then_convenience_script", True, ["repo"], True),
        ("repository_then_convenience_script", False, ["repo", "script"], True),
        ("convenience_script", True, ["script"], True),
        ("skip", True, [], False),
    ],
)
def test_linux_install_follows_the_method(method, repo_ok, expected_calls, expected_result):
    from scripts.installer.platforms.linux import LinuxInstaller

    installer = LinuxInstaller(ui=None, debug=False, control_flow=ControlFlow.INSTALL)
    context = _linux_context()
    context.set_item_value(KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD, method)
    calls = []

    def from_repo():
        calls.append("repo")
        return repo_ok

    def from_script():
        calls.append("script")
        return True

    with patch.object(installer, "is_docker_installed", return_value=False), patch.object(
        installer, "_install_docker_from_repo", side_effect=from_repo
    ), patch.object(installer, "_install_docker_convenience_script", side_effect=from_script), patch.object(
        installer, "_finalize_docker_installation", return_value=True
    ):
        assert installer.install_docker(context) is expected_result
    assert calls == expected_calls

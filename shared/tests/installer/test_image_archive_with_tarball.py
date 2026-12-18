#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""A container images archive goes with a Malcolm tarball, and is loaded during installation.

Installing from the release artifacts, the packaged installer extracts the Malcolm tarball and hands
off to the installer inside it. The images archive used to be loaded right then, before Docker is
installed (so it failed on a fresh system, reported as success), and the installer handed off to
asked about it again, and on a yes loaded it and stopped without configuring or installing anything.

Now the archive is only chosen up front (and only along with a tarball, or when named with
--image-file), passed to the installer handed off to by its path, and loaded by the installation
steps once the container runtime is installed. A load that fails is a warning, and the installation
carries on.
"""

import io
import os
import secrets
import tarfile
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import scripts.installer.utils.artifact_utils as artifact_utils
from scripts.installer.actions import shared as shared_actions
from scripts.installer.configs.constants.enums import ControlFlow, InstallerResult
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from installer_mocks import MockPlatform


def _tar(path, members, mode):
    with tarfile.open(path, mode) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return str(path)


@pytest.fixture
def artifacts(tmp_path):
    malcolm = _tar(tmp_path / "malcolm_20261217_190038_abc.tar.gz", {"malcolm/docker-compose.yml": b"services: {}\n"}, "w:gz")
    images = _tar(tmp_path / "malcolm_20261217_190038_abc_images.tar.xz", {"manifest.json": b"[]"}, "w:xz")
    return malcolm, images


class _UI:
    """Answers the installer's questions from a list, and fails on any it wasn't expecting."""

    def __init__(self, answers=()):
        self.answers = list(answers)
        self.asked = []

    def ask_yes_no(self, question, default=True):
        self.asked.append(question)
        assert self.answers, f"unexpected question: {question}"
        return self.answers.pop(0)

    def ask_new_directory(self, prompt, default):
        self.asked.append(prompt)
        return default


class _WritesFiles:
    def should_write_files(self):
        return True


def _args(mfile="", ifile="", non_interactive=False):
    return SimpleNamespace(mfile=mfile, ifile=ifile, non_interactive=non_interactive)


def _not_called(*args, **kwargs):
    raise AssertionError("not expected to be called")


def _sentinel():
    return secrets.token_hex(32)


# ---------------------------------------------------------------- choosing (before configuration)


def test_handed_off_installer_takes_the_archive_it_was_given(artifacts, tmp_path):
    _, images = artifacts
    ui = _UI()
    with patch.object(artifact_utils, "detect_malcolm_and_image_files", _not_called):
        result = artifact_utils.decide_and_handle_artifacts(
            _args(mfile=_sentinel(), ifile=images), ui, MalcolmConfig(), _WritesFiles(), str(tmp_path)
        )
    assert result == (False, None, images, None, None)
    assert ui.asked == []


def test_handed_off_installer_asks_nothing_when_no_archive_was_chosen(tmp_path):
    ui = _UI()
    with patch.object(artifact_utils, "detect_malcolm_and_image_files", _not_called):
        result = artifact_utils.decide_and_handle_artifacts(
            _args(mfile=_sentinel(), ifile=_sentinel()), ui, MalcolmConfig(), _WritesFiles(), str(tmp_path)
        )
    assert result == (False, None, None, None, None)
    assert ui.asked == []


def test_images_archive_without_a_tarball_isnt_offered(artifacts, tmp_path):
    _, images = artifacts
    ui = _UI()
    with patch.object(artifact_utils, "detect_malcolm_and_image_files", return_value=([], [images])):
        result = artifact_utils.decide_and_handle_artifacts(_args(), ui, MalcolmConfig(), _WritesFiles(), str(tmp_path))
    assert result == (False, None, None, None, None)
    assert ui.asked == []


def test_tarball_and_images_chosen_together_and_nothing_loaded_yet(artifacts, tmp_path):
    malcolm, images = artifacts
    ui = _UI(answers=[True, True])  # use the tarball, (install path), use the images
    install_path = tmp_path / "malcolm"
    with patch.object(artifact_utils, "detect_malcolm_and_image_files", return_value=([malcolm], [images])), patch(
        "scripts.installer.utils.file_utils.extract_image_files", _not_called
    ), patch.object(artifact_utils, "extract_image_files", _not_called, create=True):
        handled, sel_m, sel_i, sel_path, cfg_dir = artifact_utils.decide_and_handle_artifacts(
            _args(), ui, MalcolmConfig(), _WritesFiles(), str(tmp_path)
        )
    assert handled is True
    assert (sel_m, sel_i, sel_path) == (malcolm, images, str(install_path))
    assert os.path.isfile(install_path / "docker-compose.yml")  # extracted
    assert len(ui.asked) == 3


def test_images_archive_named_without_a_tarball_is_kept_for_installation(artifacts, tmp_path):
    _, images = artifacts
    ui = _UI()
    with patch.object(artifact_utils, "detect_malcolm_and_image_files", return_value=([], [])), patch(
        "scripts.installer.utils.file_utils.extract_image_files", _not_called
    ), patch.object(artifact_utils, "extract_image_files", _not_called, create=True):
        result = artifact_utils.decide_and_handle_artifacts(
            _args(ifile=images), ui, MalcolmConfig(), _WritesFiles(), str(tmp_path)
        )
    assert result == (False, None, images, None, None)


# ------------------------------------------------------------ loading (during the installation steps)


@pytest.fixture
def malcolm_dir(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    return tmp_path


def _context(image_archive=None):
    ctx = InstallContext()
    ctx.image_archive = image_archive
    return ctx


def _docker_operations(malcolm_dir, ctx, platform, load_result=True):
    loads = []

    def load(image_file, install_path, runtime_bin="docker"):
        loads.append((image_file, install_path, runtime_bin))
        return load_result

    with patch.object(shared_actions, "extract_image_files", load), patch.object(
        shared_actions, "discover_compose_command", return_value=["docker", "compose"]
    ):
        result = shared_actions.perform_docker_operations(MalcolmConfig(), str(malcolm_dir / "config"), platform, ctx)
    return result, loads


def test_installation_loads_the_chosen_archive(artifacts, malcolm_dir):
    _, images = artifacts
    result, loads = _docker_operations(malcolm_dir, _context(images), MockPlatform())
    assert loads == [(images, str(malcolm_dir), "docker")]
    assert result[0] == InstallerResult.SUCCESS


def test_a_failed_load_is_a_warning_and_installation_carries_on(artifacts, malcolm_dir):
    _, images = artifacts
    warnings = []
    with patch.object(shared_actions.InstallerLogger, "warning", side_effect=warnings.append):
        result, loads = _docker_operations(malcolm_dir, _context(images), MockPlatform(), load_result=False)
    assert len(loads) == 1
    assert result[0] == InstallerResult.SUCCESS
    assert any("weren't loaded; continuing" in w for w in warnings)


def test_dry_run_says_it_would_load(artifacts, malcolm_dir):
    _, images = artifacts
    infos = []
    with patch.object(shared_actions.InstallerLogger, "info", side_effect=infos.append):
        platform = MockPlatform()
        platform.control_flow = ControlFlow.DRYRUN
        _, loads = _docker_operations(malcolm_dir, _context(images), platform)
    assert loads == []
    assert any("would load container images" in i for i in infos)


def test_no_archive_no_load(malcolm_dir):
    _, loads = _docker_operations(malcolm_dir, _context(None), MockPlatform())
    assert loads == []

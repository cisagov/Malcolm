#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Changes that need a reboot are recorded as the installation makes them, so the installer can
tell the user to reboot at the end, and why."""

from unittest.mock import patch

from scripts.installer.configs.constants.enums import ControlFlow
from scripts.installer.core.install_context import InstallContext
from scripts.installer.platforms.base import format_restart_notice


def _linux(control_flow=ControlFlow.INSTALL):
    from scripts.installer.platforms.linux import LinuxInstaller

    return LinuxInstaller(ui=None, debug=False, control_flow=control_flow)


def test_notice_lists_the_reasons():
    notice = format_restart_notice(["installed Docker", "added vagrant to the docker group"])
    assert notice.startswith("Reboot this system before starting Malcolm.")
    assert "  - installed Docker" in notice and "  - added vagrant to the docker group" in notice


def test_reasons_are_recorded_once():
    installer = _linux()
    installer.note_restart_needed("installed Docker")
    installer.note_restart_needed("installed Docker")
    assert installer.restart_reasons == ["installed Docker"]


def test_installing_docker_and_adding_users_need_a_restart():
    installer = _linux()
    context = InstallContext()
    context.initialize_for_platform("linux")
    context.docker_extra_users = ["vagrant"]
    with patch.object(installer, "_configure_docker_service"), patch.object(
        installer, "is_docker_installed", return_value=True
    ), patch.object(installer, "run_process", return_value=(0, [])):
        assert installer._finalize_docker_installation(context) is True
    assert installer.restart_reasons[0] == "installed Docker"
    assert any("vagrant" in reason and "docker group" in reason for reason in installer.restart_reasons)


def test_a_failed_group_change_isnt_a_reason():
    installer = _linux()
    with patch.object(installer, "run_process", return_value=(1, ["usermod: no such user"])):
        installer._add_users_to_docker_group(["nobody-here"])
    assert installer.restart_reasons == []


def test_limits_only_need_a_restart_when_written(tmp_path, monkeypatch):
    from scripts.installer.platforms.utils import linux_tweaks

    installer = _linux()
    monkeypatch.setattr(linux_tweaks, "_should_apply_tweak", lambda ctx, name: True)
    monkeypatch.setattr(linux_tweaks, "_write_managed_file", lambda *a, **k: (True, "Already configured: x"))
    linux_tweaks.apply_security_limits(None, str(tmp_path), installer, None)
    assert installer.restart_reasons == []

    monkeypatch.setattr(linux_tweaks, "_write_managed_file", lambda *a, **k: (True, "Wrote /etc/security/limits.d/99-malcolm.conf"))
    linux_tweaks.apply_security_limits(None, str(tmp_path), installer, None)
    assert len(installer.restart_reasons) == 1 and "limits" in installer.restart_reasons[0]

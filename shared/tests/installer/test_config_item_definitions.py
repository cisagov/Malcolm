#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""Checks on individual config item definitions that every front end relies on."""

from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY
from scripts.malcolm_constants import WidgetType


def test_password_widgets_are_password_items():
    """The TUI/DUI mask by is_password and the GUI by widget type, so they have to agree."""
    cfg = MalcolmConfig()
    unmasked = [
        key
        for key, item in cfg.get_all_config_items().items()
        if item.widget_type == WidgetType.PASSWORD and not item.is_password
    ]
    assert unmasked == []


def test_preserved_file_password_is_masked_in_logs():
    cfg = MalcolmConfig()
    assert cfg.loggable_value(KEY_CONFIG_ITEM_FILE_CARVE_HTTP_SERVE_ENCRYPT_KEY, "hunter2") == "********"


def test_syslog_ports_take_zero_for_disabled_or_a_port_number():
    import pytest

    from scripts.installer.configs.constants.configuration_item_keys import (
        KEY_CONFIG_ITEM_SYSLOG_TCP_PORT,
        KEY_CONFIG_ITEM_SYSLOG_UDP_PORT,
    )
    from scripts.installer.utils.exceptions import ConfigValueValidationError

    cfg = MalcolmConfig()
    for key in (KEY_CONFIG_ITEM_SYSLOG_TCP_PORT, KEY_CONFIG_ITEM_SYSLOG_UDP_PORT):
        for good in (0, 514, 65535):
            cfg.set_value(key, good)
            assert cfg.get_value(key) == good
        for bad in (-1, 65536, True, "514"):
            with pytest.raises(ConfigValueValidationError):
                cfg.set_value(key, bad)


def test_settings_file_with_a_non_object_root_is_a_clean_error(tmp_path):
    import pytest

    from scripts.installer.utils.exceptions import FileOperationError
    from scripts.installer.utils.settings_file_handler import SettingsFileHandler

    settings = tmp_path / "settings.json"
    settings.write_text("[1, 2, 3]")
    with pytest.raises(FileOperationError):
        SettingsFileHandler(MalcolmConfig()).load_from_file(str(settings))


def test_env_values_are_read_without_interpolation(tmp_path, monkeypatch):
    """A ${VAR} in a .env value is kept as written, not expanded from the installer's environment."""
    monkeypatch.setenv("INSTALLER_TEST_SECRET_PART", "expanded")
    cfg = MalcolmConfig()
    file_name = sorted(cfg._env_mapper.get_all_file_names())[0]
    (tmp_path / file_name).write_text(
        "INSTALLER_TEST_LITERAL=p@ss${INSTALLER_TEST_SECRET_PART}\nINSTALLER_TEST_DEFAULT=${NOPE:-fallback}\n"
    )
    values = cfg._collect_env_values(str(tmp_path))
    assert values["INSTALLER_TEST_LITERAL"] == "p@ss${INSTALLER_TEST_SECRET_PART}"
    assert values["INSTALLER_TEST_DEFAULT"] == "${NOPE:-fallback}"


def test_uid_gid_from_process_env_is_read_without_interpolation(tmp_path, monkeypatch):
    from scripts.malcolm_common import GetUidGidFromEnv

    monkeypatch.setenv("INSTALLER_TEST_UID", "4242")
    (tmp_path / "process.env").write_text("PUID=${INSTALLER_TEST_UID}\nPGID=1000\n")
    ids = GetUidGidFromEnv(str(tmp_path))
    assert ids["PUID"] == "${INSTALLER_TEST_UID}"
    assert ids["PGID"] == "1000"

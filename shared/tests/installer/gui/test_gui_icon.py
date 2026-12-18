#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The installer's windows get the Malcolm or Hedgehog icon instead of the window manager's default."""

from gui_requirements import require_gui

require_gui()

from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS  # noqa: E402
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.core.install_context import InstallContext
from scripts.installer.core.malcolm_config import MalcolmConfig
from scripts.malcolm_constants import PROFILE_HEDGEHOG


def test_root_gets_an_icon(root):
    # the shared test root comes from tk_root.new_root(), like the installer's
    assert getattr(root, "_installer_icon_photos", None)


def test_main_window_sets_the_profiles_icon(root, monkeypatch):
    from scripts.installer.ui.gui import main_window

    profiles = []
    real_apply = main_window.apply_window_icon
    monkeypatch.setattr(main_window, "apply_window_icon", lambda r, p: profiles.append(p) or real_apply(r, p))

    cfg = MalcolmConfig()
    cfg.set_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE, PROFILE_HEDGEHOG)
    main_window.MainWindow(cfg, InstallContext(), MAIN_MENU_ITEM_KEYS, root=root, build_only=True)
    assert profiles == [PROFILE_HEDGEHOG]
    assert root._installer_icon_photos

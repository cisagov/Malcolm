#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

import argparse
import glob
import os
import pathlib
import secrets
import signal
import sys
import types

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

# Dynamically create a module named "scripts" which points to this directory
if "scripts" not in sys.modules:
    scripts_module = types.ModuleType("scripts")
    scripts_module.__path__ = [os.path.dirname(os.path.abspath(__file__))]
    sys.modules["scripts"] = scripts_module

sys.dont_write_bytecode = True

# before anything imports a third-party module: use the modules in the Malcolm directory's .venv
#   (e.g., the GUI's, or all of them where the system's Python doesn't have them)
from scripts.malcolm_utils import add_local_venv

LOCAL_VENV_SITE_PACKAGES, LOCAL_VENV_PROBLEM = add_local_venv(
    os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
)

from scripts.malcolm_constants import (
    DEFAULT_INDEX_DIR,
    DEFAULT_INDEX_SNAPSHOT_DIR,
    DEFAULT_SURICATA_LOG_DIR,
    DEFAULT_ZEEK_LOG_DIR,
    DEFAULT_FILESCAN_LOG_DIR,
    MALCOLM_DB_DIR,
    MALCOLM_LOGS_DIR,
    MALCOLM_PCAP_DIR,
    PROFILE_KEY,
    PROFILE_MALCOLM,
    PROFILE_HEDGEHOG,
    PresentationMode,
)

from scripts.malcolm_common import (
    DialogCanceledException,
    ClearScreen,
    DoDynamicImport,
    DotEnvDynamic,
    get_default_config_dir,
    get_malcolm_dir,
    get_platform_name,
    IsDockerComposeFile,
    LoadYamlOrJson,
    MalcolmCfgRunOnceFile,
    RequestsDynamic,
    SYSTEM_INFO,
    UserInterfaceMode,
    YAMLDynamic,
)
from scripts.malcolm_utils import (
    ChownRecursive,
    get_main_script_dir,
    LoadFileIfJson,
    touch,
)

from scripts.installer.args.basic_args import add_basic_args
from scripts.installer.args.compose_file_args import add_compose_file_args
from scripts.installer.args.environment_args import add_environment_args
from scripts.installer.args.extras_args import add_extras_args
from scripts.installer.args.install_files_args import add_install_files_args, remove_malcolm_file_args
from scripts.installer.args.presentation_args import add_presentation_args

from scripts.installer.configs.constants.installation_item_keys import *
from scripts.installer.configs.constants.configuration_item_keys import *
from scripts.installer.configs.constants.enums import InstallerResult, ControlFlow, SummaryChoice
from scripts.installer.configs.constants.constants import MAIN_MENU_ITEM_KEYS
from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_AUTHENTICATION

from scripts.installer.core.malcolm_config import LoadSource, MalcolmConfig
from scripts.installer.core.install_context import InstallContext
from scripts.installer.platforms.base import format_restart_notice
from scripts.installer.core.validation import (
    admin_account_issues,
    validate_required,
    format_validation_summary,
)

from scripts.installer.platforms import get_platform_installer

from scripts.installer.ui.dui.dui_installer_ui import DialogInstallerUI
from scripts.installer.ui.shared.splash_screen import splash_screen
from scripts.installer.ui.tui.tui_installer_ui import TUIInstallerUI

from scripts.installer.utils.artifact_utils import decide_and_handle_artifacts
from scripts.installer.utils.env_file_utils import write_configuration_files
from scripts.installer.actions.auth_provisioning import ProvisionStatus, compose_context_for, provision_auth_files
from scripts.installer.actions.shared import update_compose_files
from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.utils.host_memory_preflight import (
    host_memory_check_applies,
    linux_swap_total_kib,
    low_memory_warning,
)
from scripts.installer.utils.settings_file_handler import SettingsFileHandler
from scripts.installer.utils.identity_files import restore_identity
from scripts.installer.utils.settings_crypto import is_encrypted_settings, read_password_file
from scripts.installer.utils.settings_scope import SettingsScope, env_var_is_auth

###################################################################################################
SCRIPT_NAME = os.path.basename(__file__)
SCRIPT_PATH = os.path.dirname(os.path.realpath(__file__))
ORIG_PATH = os.getcwd()


@dataclass
class InstallerDirs:
    input_dir: str
    output_dir: str


def build_arg_parser(parser: argparse.ArgumentParser) -> None:
    """Add arguments specific to the installer itself"""
    add_basic_args(parser)
    add_presentation_args(parser)
    add_compose_file_args(parser)
    add_environment_args(parser)
    add_install_files_args(parser)
    add_extras_args(parser)
    # add_test_args(parser)


def create_ui_implementation(presentation_mode: PresentationMode, ui_mode_flag: UserInterfaceMode, maximize: bool = False):
    """Create the appropriate UI implementation based on interface mode.

    Args:
        presentation_mode: tui/gui/silent
        ui_mode_flag: User interface mode flag (dialog or input)

    Returns:
        Appropriate UI implementation instance
    """

    if presentation_mode == PresentationMode.MODE_TUI:
        return TUIInstallerUI(ui_mode_flag)
    elif presentation_mode == PresentationMode.MODE_DUI:
        return DialogInstallerUI(UserInterfaceMode.InteractionDialog)
    elif presentation_mode == PresentationMode.MODE_GUI:
        from scripts.installer.ui.gui.gui_installer_ui import GUIInstallerUI

        return GUIInstallerUI(maximize=maximize)
    elif presentation_mode == PresentationMode.MODE_SILENT:
        return None
    else:
        raise Exception("Unsupported interface mode")


def handle_artifact_path_preseed_file(malcolm_config):

    # special case for the Malcolm ISO-installed environment: if the file .os-disk-config-defaults was created by
    # the environment (os-disk-config.py) we'll use those as defaults for the artifact storage directories.
    # These are the lowest-precedence source: a path from the compose file, .env files, or an imported
    # settings file wins over them.
    disk_format_info_file = os.path.join(
        os.path.realpath(os.path.join(get_main_script_dir(), "..")), ".os-disk-config-defaults"
    )
    if malcolm_config and os.path.isfile(disk_format_info_file):
        try:
            preseed_name = os.path.basename(disk_format_info_file)
            with open(disk_format_info_file) as f:
                disk_format_info = LoadFileIfJson(f)

            if disk_format_info := {k: v for k, v in disk_format_info.items() if os.path.isdir(v)}:

                dirs_to_create = {
                    MALCOLM_DB_DIR: [DEFAULT_INDEX_DIR, DEFAULT_INDEX_SNAPSHOT_DIR],
                    MALCOLM_LOGS_DIR: [DEFAULT_ZEEK_LOG_DIR, DEFAULT_SURICATA_LOG_DIR, DEFAULT_FILESCAN_LOG_DIR],
                }
                for base_key, subdirs in dirs_to_create.items():
                    if base_path := disk_format_info.get(base_key):
                        for subdir in subdirs:
                            pathlib.Path(os.path.join(base_path, subdir)).mkdir(parents=False, exist_ok=True)

                paths_to_check = [
                    (MALCOLM_DB_DIR, DEFAULT_INDEX_DIR, KEY_CONFIG_ITEM_INDEX_DIR, True),
                    (MALCOLM_DB_DIR, DEFAULT_INDEX_SNAPSHOT_DIR, KEY_CONFIG_ITEM_INDEX_SNAPSHOT_DIR, True),
                    (MALCOLM_PCAP_DIR, None, KEY_CONFIG_ITEM_PCAP_DIR, False),
                    (MALCOLM_LOGS_DIR, DEFAULT_SURICATA_LOG_DIR, KEY_CONFIG_ITEM_SURICATA_LOG_DIR, True),
                    (MALCOLM_LOGS_DIR, DEFAULT_ZEEK_LOG_DIR, KEY_CONFIG_ITEM_ZEEK_LOG_DIR, True),
                    (MALCOLM_LOGS_DIR, DEFAULT_FILESCAN_LOG_DIR, KEY_CONFIG_ITEM_FILESCAN_LOG_DIR, True),
                ]
                default_storage = True
                with malcolm_config.bulk_load():
                    for base_key, subdir, config_key, path_must_exist in paths_to_check:
                        if base_path := disk_format_info.get(base_key):
                            path = os.path.realpath(os.path.join(base_path, subdir) if subdir else base_path)
                            if (not path_must_exist) or os.path.isdir(path):
                                malcolm_config.load_value(config_key, path, LoadSource.PRESEED, preseed_name)
                                default_storage = False
                    if not default_storage:
                        malcolm_config.load_value(
                            KEY_CONFIG_ITEM_USE_DEFAULT_STORAGE_LOCATIONS, False, LoadSource.PRESEED, preseed_name
                        )

        except Exception as e:
            InstallerLogger.error(f"Failed to set path defaults from {os.path.basename(disk_format_info_file)}: {e}")


def handle_config_directories_tui_mode(
    malcolm_config,
    ui_impl,
    non_interactive,
    use_defaults,
    load_existing_env: Optional[bool],
    importing_configs: bool,
    dirs: InstallerDirs,
    no_write: bool = False,
) -> Tuple[bool, Optional[str]]:
    """Handle config directory validation and setup for TUI/DUI/Silent modes.

    This decides (prompting if needed) whether to load existing .env files, but doesn't load
    them: every configuration source is loaded together afterward by load_configuration_sources.

    Args:
        malcolm_config: MalcolmConfig instance
        ui_impl: UI implementation
        non_interactive: Whether in non-interactive mode
        use_defaults: Whether to use default values

    Returns:
        (success, the directory of .env files to load or None)
    """
    # Note: MalcolmConfig initialization earlier will fail fast if templates are missing.

    env_dir_to_load = None

    # 2. Ensure output config directory exists
    if not os.path.exists(dirs.output_dir):
        if non_interactive:
            if no_write:
                InstallerLogger.error(
                    f"Dry run: output config directory not found and cannot prompt in non-interactive mode: {dirs.output_dir}"
                )
                return False, None
            try:
                os.makedirs(dirs.output_dir, exist_ok=True)
                InstallerLogger.info(f"Created output config directory: {dirs.output_dir}") # fmt: skip
            except Exception as e:
                InstallerLogger.error(f"Failed to create output config directory: {e}")
                return False, None
        else:
            # interactive: prompt, even in dry-run
            prompt = f"Provided output config directory:\n{dirs.output_dir} does not exist\nDo you want to create it?"
            if ui_impl and ui_impl.ask_yes_no(prompt, default=True):
                if no_write:
                    InstallerLogger.info(f"Dry run: would create output config directory: {dirs.output_dir}")
                else:
                    try:
                        os.makedirs(dirs.output_dir, exist_ok=True)
                        InstallerLogger.info(f"Created output config directory: {dirs.output_dir}") # fmt: skip
                    except Exception as e:
                        InstallerLogger.error(f"Failed to create output config directory: {e}") # fmt: skip
                        return False, None
            else:
                InstallerLogger.info("Output directory creation declined by user.") # fmt: skip
                return False, None

    # 3. If not using defaults, decide whether to load existing .env files
    if not use_defaults:
        env_files = []
        try:
            if os.path.isdir(dirs.input_dir):
                env_files = [f for f in os.listdir(dirs.input_dir) if f.endswith(".env")]
        except Exception as e:
            InstallerLogger.warning(f"Could not scan for .env files in {dirs.input_dir}: {e}")

        if env_files:
            decision = load_existing_env
            if (decision is None) and (not importing_configs):
                if non_interactive:
                    decision = True
                elif ui_impl:
                    decision = ui_impl.ask_yes_no(
                        f"Found existing .env files in: {dirs.input_dir}\nDo you want to load settings from these files?",
                        default=True,
                    )
            if decision:
                env_dir_to_load = dirs.input_dir
            elif importing_configs and (decision is None):
                # the imported settings file decides (a scope-limited one loads the existing files
                #   beneath it later), so there's nothing to report here
                InstallerLogger.debug("Not loading existing .env files here: a settings file is being imported")
            else:
                InstallerLogger.info("Skipping load of existing .env files.") # fmt: skip
        else:
            if importing_configs:
                # When importing a settings file, skip any prompts to ingest config/
                InstallerLogger.info(
                    "Skipping config directory ingestion prompts because --import-malcolm-config-file was provided."
                )
            else:
                # no .env files in provided input directory
                default_dir = get_default_config_dir()

                # If we're already using the default config directory and it has no .env files,
                # this is likely a first-time install - skip the prompt and continue
                if os.path.abspath(dirs.input_dir) == os.path.abspath(default_dir):
                    InstallerLogger.info(
                        "No existing .env files found in config directory. Proceeding with fresh configuration."
                    )
                    # Continue with the install - no need to prompt
                else:
                    InstallerLogger.warning(f"No .env files detected in provided input directory: {dirs.input_dir}")
                    if non_interactive:
                        InstallerLogger.warning(
                            "Non-interactive mode: cannot prompt to use default config/. Proceeding with fresh configuration."
                        )

                    # interactive: offer to use the default config/ directory instead
                    elif ui_impl and ui_impl.ask_yes_no(
                        f"No .env files found in {dirs.input_dir}.\nCheck default config directory instead?\n({default_dir})",
                        default=True,
                    ):
                        dirs.input_dir = default_dir
                        try:
                            fallback_env_files = [f for f in os.listdir(dirs.input_dir) if f.endswith(".env")]
                        except Exception:
                            fallback_env_files = []

                        if fallback_env_files:
                            decision = load_existing_env
                            if (decision is None) and (not importing_configs):
                                decision = ui_impl.ask_yes_no(
                                    f"Found .env files in: {dirs.input_dir}\nDo you want to load settings from these files?",
                                    default=True,
                                )
                            if decision:
                                env_dir_to_load = dirs.input_dir
                            else:
                                InstallerLogger.info("Skipping load of existing .env files.")
                        else:
                            InstallerLogger.info(
                                "No existing .env files found in config directory. Proceeding with fresh configuration."
                            )

                    else:
                        InstallerLogger.info(
                            "No existing .env files found in config directory. Proceeding with fresh configuration."
                        )

    return True, env_dir_to_load


def load_configuration_sources(
    malcolm_config: MalcolmConfig,
    install_context: InstallContext,
    settings_file: Optional[str],
    settings_config_only: bool,
    env_dir: Optional[str],
    compose_file: Optional[str],
    settings_password: Optional[str] = None,
    settings_scope: SettingsScope = SettingsScope.ALL,
) -> Tuple[Optional[Dict[str, List[str]]], Optional[SettingsFileHandler]]:
    """Load every configuration source as one operation.

    Precedence, highest first (see LoadSource): values determined by the command line, the imported
    settings file, the .env backup inside that file, existing .env files, the existing compose file,
    and the ISO storage defaults. A source only fills in what higher-precedence sources didn't
    supply. Loading them all inside one bulk_load means the dependency rules run once, at the end,
    and can't overwrite one loaded value because of another.

    Args:
        malcolm_config: MalcolmConfig instance
        install_context: InstallContext instance (the settings file can include installation options)
        settings_file: --import-malcolm-config-file, if given
        settings_config_only: Only import the configuration section of the settings file
        env_dir: Directory of existing .env files to load, if any
        compose_file: -f/--configure-file, if given
        settings_password: Password for an encrypted settings file
        settings_scope: Which part of the settings file to import (--settings-scope)

    Returns:
        (the settings file's missing-item report, the handler that loaded it), both None without a
        settings file. The handler holds the file's .env backup and identity files for saving.
        Exits on load failure.
    """
    missing_items = None
    settings_handler = None
    with malcolm_config.bulk_load():
        if settings_file:
            try:
                settings_handler = SettingsFileHandler(malcolm_config, install_context)
                missing_items = settings_handler.load_from_file(
                    settings_file,
                    config_only=settings_config_only,
                    password=settings_password,
                    scope=settings_scope,
                )
                InstallerLogger.info(f"Successfully loaded settings from: {settings_file}") # fmt: skip
            except Exception as e:
                InstallerLogger.error(f"Failed to load settings from {settings_file}: {e}") # fmt: skip
                sys.exit(1)

        if env_dir:
            try:
                malcolm_config.load_from_env_files(env_dir)
                malcolm_config.load_from_auth_files(get_malcolm_dir())
                InstallerLogger.info(f"Loaded existing .env files from: {env_dir}") # fmt: skip
            except Exception as e:
                InstallerLogger.error(f"Failed to load .env files from {env_dir}: {e}") # fmt: skip
                sys.exit(1)
            try:
                loaded_from_compose_filename = malcolm_config.load_from_compose_file(env_dir, compose_file)
                InstallerLogger.info(f"Loaded config from: {loaded_from_compose_filename}") # fmt: skip
            except Exception as e:
                InstallerLogger.error(f"Failed to load config from compose file: {e}") # fmt: skip
                sys.exit(1)

        handle_artifact_path_preseed_file(malcolm_config)

    return missing_items, settings_handler


SETTINGS_PASSWORD_ENV = "MALCOLM_SETTINGS_PASSWORD"


def settings_password_from_args(parsed_args) -> Optional[str]:
    """The settings file password from --settings-password-file or MALCOLM_SETTINGS_PASSWORD."""
    if getattr(parsed_args, "settingsPasswordFile", None):
        try:
            return read_password_file(parsed_args.settingsPasswordFile) or None
        except Exception as e:
            InstallerLogger.error(f"Could not read the settings password file {parsed_args.settingsPasswordFile}: {e}")
            sys.exit(1)
    return os.environ.get(SETTINGS_PASSWORD_ENV) or None


def settings_password_for_import(parsed_args, settings_file: Optional[str], ui_impl) -> Optional[str]:
    """The password to decrypt settings_file, if it's encrypted: from the arguments or the
    environment, or asked for when there's a user interface."""
    if not settings_file:
        return None
    if password := settings_password_from_args(parsed_args):
        return password
    try:
        data, _ = LoadYamlOrJson(settings_file)
    except Exception:
        return None  # the load reports the problem
    if is_encrypted_settings(data) and (ui_impl is not None):
        return ui_impl.ask_password(f"Password for the encrypted settings file {os.path.basename(settings_file)}")
    return None


def settings_password_for_export(parsed_args, ui_impl) -> Tuple[bool, Optional[str]]:
    """(go ahead, password) for an export: the password from the arguments or the environment, or,
    with a user interface, asked for (twice; blank exports unencrypted). A mismatch cancels."""
    if password := settings_password_from_args(parsed_args):
        return True, password
    if ui_impl is None:
        return True, None
    password = ui_impl.ask_password(
        "Password to encrypt the exported settings file (leave blank to save it unencrypted, with any "
        "passwords in it in plain text)"
    )
    if not password:
        return True, None
    if ui_impl.ask_password("Password to encrypt the exported settings file (again)") != password:
        ui_impl.display_error("The two passwords didn't match, so the settings file wasn't exported.")
        return False, None
    return True, password


def handle_config_directories_gui_mode(
    dirs: InstallerDirs, no_write: bool = False, root=None
) -> Tuple[bool, Optional[str]]:
    """Handle config directory setup for GUI mode (the GUI's version of handle_config_directories_tui_mode).

    Settings are read from dirs.input_dir and saved to dirs.output_dir, which come from
    --environment-dir-input and -e/--environment-dir (both default to this Malcolm's config
    directory). This creates the output directory if needed and asks whether to load existing
    settings, but doesn't load them: load_configuration_sources does that afterward. If the user
    copies settings from another directory, dirs.input_dir is updated to it.

    Args:
        dirs: input/output config directories
        no_write: dry run (don't create the output directory)
        root: the GUI's hidden root window, if it has one (GUIInstallerUI.root()); otherwise a
              temporary one is made for the dialogs

    Returns:
        (success, the directory of .env files to load or None); success is False if the user cancelled
    """
    from scripts.installer.ui.gui.dialogs.config_ingest_dialog import settings_prompt_kind

    default_dir = get_default_config_dir()
    create_output = not os.path.isdir(dirs.output_dir)
    prompt_kind = settings_prompt_kind(dirs.input_dir, default_dir)
    if not create_output and prompt_kind is None:
        InstallerLogger.info("No existing .env files found in config directory. Proceeding with fresh configuration.")
        return True, None

    import customtkinter
    from scripts.installer.ui.gui.components.dialog import show_confirmation_dialog
    from scripts.installer.ui.gui.dialogs.config_ingest_dialog import show_load_settings_dialog

    own_root = root is None
    if own_root:
        # GUIInstallerUI does this when it's created; without it, do it here
        from scripts.installer.ui.gui.gui_preferences import saved_appearance_mode

        customtkinter.set_appearance_mode(saved_appearance_mode())
        customtkinter.set_default_color_theme("blue")
    if own_root:
        from scripts.installer.ui.gui.tk_root import new_root

        root = new_root()

    # Ctrl+C in the terminal ends the run (new_root set that up for the GUI's root)
    root.update()

    try:
        if create_output:
            if not show_confirmation_dialog(
                root,
                f"Malcolm's settings directory doesn't exist:\n{dirs.output_dir}\n\nCreate it?",
                title="Create Settings Directory",
                width=480,
                ok_text="Create",
                cancel_text="Cancel",
            ):
                InstallerLogger.info("Output directory creation declined by user.")
                return False, None
            if no_write:
                InstallerLogger.info(f"Dry run: would create output config directory: {dirs.output_dir}")
            else:
                try:
                    os.makedirs(dirs.output_dir, exist_ok=True)
                    InstallerLogger.info(f"Created output config directory: {dirs.output_dir}")
                except Exception as e:
                    InstallerLogger.error(f"Failed to create output config directory: {e}")
                    return False, None

        if prompt_kind is None:
            return True, None
        success, env_dir_to_load = show_load_settings_dialog(root, dirs.input_dir, dirs.output_dir, prompt_kind)
        if success and env_dir_to_load:
            dirs.input_dir = env_dir_to_load
        return success, env_dir_to_load

    finally:
        if own_root:
            try:
                root.quit()
            except Exception:
                pass
            root.destroy()


def failed_provisioning_steps(results) -> List[str]:
    """The names of the auth provisioning steps that failed (each was logged when it failed)."""
    return [r.name for r in (results or []) if r.status == ProvisionStatus.FAILED]


def run_container_provisioning(malcolm_config, config_dir: str, parsed_args, platform_installer) -> List[str]:
    """The auth provisioning steps that run a tool in one of Malcolm's containers (e.g., storing an
    email sender account in OpenSearch's keystore). Nothing happens unless one of them has work.
    Returns the names of the steps that failed."""
    compose_file = parsed_args.malcolmComposeFile or os.path.join(get_malcolm_dir(), "docker-compose.yml")

    def context():
        try:
            return compose_context_for(
                malcolm_config, config_dir, compose_file, platform_installer, debug=bool(parsed_args.debug)
            )
        except Exception as e:
            InstallerLogger.debug(f"Could not set up the container runtime for the auth provisioning steps: {e}")
            return None

    return failed_provisioning_steps(
        provision_auth_files(malcolm_config, config_dir, phase='containers', compose_context=context)
    )


def auth_context_note(malcolm_config) -> str:
    """For install.py --auth: the settings around authentication that it doesn't change."""
    profile = malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
    if profile == PROFILE_MALCOLM:
        primary = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE) or "opensearch-local"
        netbox = malcolm_config.get_value(KEY_CONFIG_ITEM_NETBOX_MODE) or "disabled"
        return f"Document store: {primary} · NetBox: {netbox} (change these with ./scripts/configure)"
    url = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL) or "not set"
    return f"Malcolm's OpenSearch: {url} (change it with ./scripts/configure)"


def configuration_only_run(control_flow, parsed_args) -> bool:
    """Whether this run only writes configuration, as the interfaces show it (the installation
    options, the summary). A dry run's control flow is DRYRUN even with --configure, but it's a
    preview of a configuration-only run, not of an installation."""
    return bool(control_flow.is_config_only() or getattr(parsed_args, "configOnly", False))


def run_interactive_configuration(ui_impl, malcolm_config, install_context, debug_mode: bool) -> bool:
    """Run the configuration menu until the required settings are filled in.

    Returns False (after logging why) if the user cancelled.
    """
    while True:
        config_success = ui_impl.run_configuration_menu(
            malcolm_config,
            install_context,
            main_menu_keys=(
                [KEY_MENU_ITEM_AUTHENTICATION] if getattr(malcolm_config, "auth_only", False) else MAIN_MENU_ITEM_KEYS
            ),
            debug_mode=debug_mode,
        )
        if not config_success:
            InstallerLogger.end("INSTALLER", InstallerResult.SKIPPED, "Configuration cancelled by user.")  # fmt: skip
            return False

        # Minimal dependency-aware validation before proceeding
        issues = validate_required(malcolm_config)
        if not issues:
            return True

        # Provide a single dialog combining the summary and the prompt
        summary = format_validation_summary(issues)
        combined_message = (
            f"{summary}\n\nReturn to configuration to fix these now?"
            if summary
            else "Missing required settings. Return to configuration to fix these now?"
        )
        if not ui_impl.ask_yes_no(combined_message, default=True, force_interaction=True):
            InstallerLogger.end(
                "INSTALLER",
                InstallerResult.SKIPPED,
                "Missing required settings; installation cancelled by user.",
            )
            return False


def handle_config_export(parsed_args, malcolm_config, install_context, ui_impl=None):
    """Handle configuration export if --export-config was specified.

    Runs after the configuration is saved (or in place of saving, in a dry run), so the export's
    .env backup and identity files are the ones just written.

    Args:
        parsed_args: Parsed command line arguments
        malcolm_config: MalcolmConfig instance with user's choices
        install_context: InstallContext instance with installation choices
        ui_impl: User interface to ask for an encryption password (None: don't ask)
    """
    result = None
    if parsed_args.exportMalcolmConfigFile is not None:
        go_ahead, password = settings_password_for_export(parsed_args, ui_impl)
        if not go_ahead:
            return None
        try:
            settings_handler = SettingsFileHandler(malcolm_config, install_context)

            # determine output filename
            if parsed_args.exportMalcolmConfigFile == "":
                # generate default filename with timestamp
                export_filename = settings_handler.generate_default_export_filename("json")
                InstallerLogger.info(f"No filename specified, using default: {export_filename}")
            else:
                export_filename = parsed_args.exportMalcolmConfigFile

            # save settings to file
            saved = settings_handler.save_to_file(
                export_filename,
                config_only=parsed_args.configOnly or install_context.config_only,
                scope=SettingsScope.parse(getattr(parsed_args, "settingsScope", None)),
                password=password,
                include_identity=not getattr(parsed_args, "exportWithoutIdentity", False),
                malcolm_path=get_malcolm_dir(),
            )
            result = export_filename
            details = []
            if saved.get("encrypted"):
                details.append("encrypted")
                if saved.get("identity_files"):
                    details.append(f"with {saved['identity_files']} identity file(s)")
            InstallerLogger.info(
                f"Configuration exported successfully to: {export_filename}"
                + (f" ({', '.join(details)})" if details else "")
            )

        except Exception as e:
            InstallerLogger.error(
                f"Failed to export settings to {export_filename if 'export_filename' in locals() else 'config file'}: {e}"
            )

    return result


def gui_library_problem() -> Optional[str]:
    """What keeps this Python from running the GUI, or None if nothing does.

    Checks everything the GUI imports up front (tkinter, customtkinter, Pillow and its ImageTk),
    so --gui fails at startup with one message naming everything that's missing, rather than
    partway through with an ImportError. tkinter comes with Python's build (Tcl/Tk), not pip.
    """
    import importlib
    import importlib.util

    problems = []
    try:
        import tkinter  # noqa: F401
    except Exception as e:
        problems.append(
            f"tkinter can't be imported ({e}); it comes with Python's build rather than pip: install "
            "your OS's Tk package for this Python (e.g., python3-tk on Debian/Ubuntu, python-tk@3.X "
            "with Homebrew on macOS), or rebuild this Python (asdf/pyenv) with Tcl/Tk available."
        )

    def installed(module_name: str) -> bool:
        try:
            return importlib.util.find_spec(module_name) is not None
        except Exception:
            return False

    missing = [package for module, package in (("customtkinter", "customtkinter"), ("PIL", "Pillow")) if not installed(module)]
    if missing:
        requirements = os.path.join(SCRIPT_PATH, "installer", "requirements-gui.txt")
        problems.append(
            f"{' and '.join(missing)} {'is' if len(missing) == 1 else 'are'} not installed for this Python; "
            f"install the GUI requirements with: {sys.executable} -m pip install -r {requirements}"
        )
    elif not installed("PIL.ImageTk"):
        problems.append("Pillow's ImageTk module is missing (on Debian/Ubuntu, install python3-pil.imagetk).")

    if not problems:
        # everything's there; make sure it actually imports
        try:
            for module_name in ("customtkinter", "PIL.Image", "PIL.ImageTk"):
                importlib.import_module(module_name)
        except Exception as e:
            problems.append(f"the GUI libraries failed to import ({e}).")

    if not problems:
        return None
    return f"{sys.executable} can't run the GUI: " + " ".join(problems)


def gui_display_problem(open_display: bool = True) -> Optional[str]:
    """Why the GUI has no display to use here, or None if it has one.

    Without open_display, only the environment is checked (cheap); with it, the display is also
    opened with tkinter, so call it that way only after gui_library_problem() comes back clean.
    """
    if not sys.platform.startswith(("win", "darwin")):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            return "no display (DISPLAY or WAYLAND_DISPLAY) is set"
    elif sys.platform == "darwin" and os.environ.get("SSH_CONNECTION") and not os.environ.get("DISPLAY"):
        # don't let Tk try to reach the window server from an SSH session
        return "this is an SSH session with no display"
    if not open_display:
        return None
    try:
        import tkinter

        probe = tkinter.Tk()
        probe.withdraw()
        probe.destroy()
    except Exception as e:
        return f"the display can't be opened ({e})"
    return None


def python_dialog_available() -> bool:
    """Whether the DUI can run: python-dialog imports and the dialog program works."""
    if not DoDynamicImport("dialog", "pythondialog"):
        return False
    try:
        import scripts.malcolm_common as malcolm_common

        malcolm_common.DialogInit()
        # read from the module: DialogInit sets the module's MainDialog, which a name imported
        #   from it beforehand wouldn't follow
        return malcolm_common.MainDialog is not None
    except Exception:
        return False


def terminal_splash_wanted(parsed_args: argparse.Namespace, presentation_mode: PresentationMode, on_terminal: bool) -> bool:
    """Whether to show the terminal splash: only for the TUI/DUI, on a terminal, unless skipped."""
    return (
        on_terminal
        and not parsed_args.skipSplash
        and not parsed_args.non_interactive
        and presentation_mode in (PresentationMode.MODE_TUI, PresentationMode.MODE_DUI)
    )


def determine_presentation_mode(parsed_args: argparse.Namespace) -> PresentationMode:
    """Determine which interface mode to use based on args and environment.

    An explicit --non-interactive, --tui, --dui or --gui wins (and --dui/--gui fail if they can't
    run). Otherwise: the GUI if its libraries are installed and there's a display, else the DUI
    if python-dialog and the dialog program are available, else the TUI.
    """
    # Check for explicit mode selection first
    if parsed_args.non_interactive:
        return PresentationMode.MODE_SILENT
    if parsed_args.tui:
        return PresentationMode.MODE_TUI
    if parsed_args.dui:
        if python_dialog_available():
            return PresentationMode.MODE_DUI
        raise RuntimeError("DUI mode was requested but python-dialog or the dialog program is not available")

    if parsed_args.gui:
        # asked for explicitly: only the libraries are checked; Tk reports any display problem
        problem = gui_library_problem()
        if not problem:
            return PresentationMode.MODE_GUI
        raise RuntimeError(f"GUI mode was requested, but {problem}")

    # nothing requested: the GUI, then the DUI, then the TUI. The cheap display check goes first,
    #   so a headless server doesn't import the GUI libraries just to skip them.
    problem = gui_display_problem(open_display=False) or gui_library_problem() or gui_display_problem()
    if not problem:
        return PresentationMode.MODE_GUI
    import importlib.util

    if importlib.util.find_spec("customtkinter") is not None:
        # the GUI is installed, so say why it isn't being used
        InstallerLogger.info(f"Not using the GUI: {problem}")
    else:
        InstallerLogger.debug(f"Not using the GUI: {problem}")

    if python_dialog_available():
        return PresentationMode.MODE_DUI

    return PresentationMode.MODE_TUI


def show_host_memory_warning(malcolm_config, ui_impl, presentation_mode: PresentationMode) -> bool:
    """Warn before config export/write when this host is clearly too small for the full local stack.

    Read-only: never changes settings. Skipped for Hedgehog, a remote primary OpenSearch, and when
    only authentication is being configured (--auth).
    """
    if getattr(malcolm_config, "auth_only", False):
        return False
    if not host_memory_check_applies(
        malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE),
        malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE),
    ):
        return False

    warning = low_memory_warning(SYSTEM_INFO.get('total_mem_bytes'), linux_swap_total_kib())
    if warning is None:
        return False

    InstallerLogger.warning(warning)
    if ui_impl is not None and presentation_mode in (
        PresentationMode.MODE_TUI,
        PresentationMode.MODE_DUI,
        PresentationMode.MODE_GUI,
    ):
        ui_impl.display_warning(warning)
    return True


def _end_on_hangup_or_termination(signum, frame):
    """SIGHUP (the terminal was closed) or SIGTERM ends the installer the way Ctrl+C would, cleaning up.

    Their default action kills the process outright, so nothing it was in the middle of cleaned up
    (e.g., the staging directory a certificate is made in). SystemExit unwinds through every finally
    and with block instead, and the menus don't take it for a cancel (they catch KeyboardInterrupt,
    then ask something, which a closed terminal can't answer). The exit status is the usual 128 plus
    the signal's number.
    """
    # the first one ends the run; another (a closing terminal often sends more than one) must not
    #   cut the cleanup short
    for name in ("SIGHUP", "SIGTERM"):
        if (sig := getattr(signal, name, None)) is not None:
            signal.signal(sig, signal.SIG_IGN)
    if signum != getattr(signal, "SIGHUP", None):
        # (after a hangup there's no terminal to write to)
        try:
            InstallerLogger.error(f"Installation stopped ({signal.Signals(signum).name}).")
        except Exception:
            pass
    raise SystemExit(128 + signum)


def main():
    for name in ("SIGHUP", "SIGTERM"):
        if (sig := getattr(signal, name, None)) is not None:
            signal.signal(sig, _end_on_hangup_or_termination)

    dirs = InstallerDirs(input_dir=get_default_config_dir(), output_dir=get_default_config_dir())

    try:
        parser = argparse.ArgumentParser(description="Malcolm Installer", conflict_handler="resolve")
        build_arg_parser(parser)
    except Exception as e:
        InstallerLogger.error(f"Failed to build installer specific argument parser: {e}")  # fmt: skip
        sys.exit(1)

    try:
        parsed_args = parser.parse_args()
        if os.path.islink(os.path.join(SCRIPT_PATH, SCRIPT_NAME)) and SCRIPT_NAME.startswith('configure'):
            parsed_args.configOnly = True
        if getattr(parsed_args, "gui", False):
            parsed_args.skipSplash = True
        if getattr(parsed_args, "authOnly", False):
            # configuring authentication alone: on the existing configuration, writing only its files
            if parsed_args.use_defaults:
                InstallerLogger.error("--auth works on the existing configuration, so it can't be used with --defaults")
                sys.exit(2)
            parsed_args.configOnly = True
            parsed_args.skipSplash = True
            parsed_args.settingsScope = SettingsScope.AUTH.value
            if parsed_args.importMalcolmConfigFile is None:
                parsed_args.loadExistingEnv = True
    except Exception as e:
        InstallerLogger.error(f"Failed to parse arguments: {e}")
        sys.exit(1)

    try:
        if (not parsed_args.configOnly) and (SYSTEM_INFO.get('platform_name') == "linux") and (os.geteuid() != 0):
            InstallerLogger.error("This installer must be run as root.") # fmt: skip
            sys.exit(1)
    except Exception as e:
        InstallerLogger.error(f"Failed to check if running as root: {e}")
        sys.exit(1)

    # determine control flow (dry-run, config-only, or full install)
    control_flow = None
    if parsed_args.dryRun:
        control_flow = ControlFlow.DRYRUN
    elif parsed_args.configOnly:
        control_flow = ControlFlow.CONFIG
    else:
        control_flow = ControlFlow.INSTALL

    imported_config_file = None

    if parsed_args.quiet:
        InstallerLogger.set_console_output(False)

    # Set up debug logging if --debug flag was provided
    if parsed_args.debug:
        InstallerLogger.set_debug_enabled(True)

    if LOCAL_VENV_PROBLEM:
        InstallerLogger.warning(LOCAL_VENV_PROBLEM)
    elif LOCAL_VENV_SITE_PACKAGES:
        InstallerLogger.debug(f"Using Python modules from {LOCAL_VENV_SITE_PACKAGES}")

    try:
        presentation_mode = determine_presentation_mode(parsed_args)
        ui_mode_flag = (
            UserInterfaceMode.InteractionDialog
            if presentation_mode == PresentationMode.MODE_DUI
            else UserInterfaceMode.InteractionInput
        )
        # buffer logs when using terminal UIs and not logging to file
        if presentation_mode in (
            PresentationMode.MODE_DUI,
            PresentationMode.MODE_TUI,
        ) and (parsed_args.logToFile is None):
            InstallerLogger.set_buffered_console(True)
        InstallerLogger.start("Determining Presentation Format") # fmt: skip
        InstallerLogger.end("Determining Presentation Format", InstallerResult.SUCCESS, f"Using {presentation_mode.name}") # fmt: skip
    except Exception as e:
        InstallerLogger.error(f"Failed to determine interface mode: {e}") # fmt: skip
        sys.exit(1)

    # Optional terminal splash screen (the terminal UIs only; the GUI has its own window)
    try:
        if terminal_splash_wanted(parsed_args, presentation_mode, sys.stdin.isatty() and sys.stdout.isatty()):
            # peek at PROFILE in process.env directly — config isn't loaded yet
            # and python-dotenv hasn't been imported
            splash_profile = PROFILE_MALCOLM
            process_env_file = os.path.join(get_default_config_dir(), "process.env")
            if os.path.isfile(process_env_file):
                with open(process_env_file) as f:
                    for line in f:
                        if line.startswith(f"{PROFILE_KEY}="):
                            splash_profile_tmp = line.split("=", 1)[1].strip()
                            splash_profile = (
                                splash_profile_tmp
                                if splash_profile_tmp in (PROFILE_MALCOLM, PROFILE_HEDGEHOG)
                                else PROFILE_MALCOLM
                            )
                            break
            splash_screen(profile=splash_profile)
    except Exception:
        # Splash is non-critical; ignore failures
        pass

    InstallerLogger.debug(f"Arguments: {sys.argv[1:]}")
    InstallerLogger.debug(f"Arguments: {parsed_args}")

    # handle log file setup if --log-to-file was specified
    if parsed_args.logToFile is not None:
        if parsed_args.logToFile == "":
            log_filename = InstallerLogger.generate_timestamped_filename()
            InstallerLogger.info(f"No log filename specified, using: {log_filename}") # fmt: skip
        else:
            log_filename = parsed_args.logToFile

        InstallerLogger.set_log_file(log_filename)
        InstallerLogger.info(f"Logging to file: {log_filename}") # fmt: skip

    for pkgLoop in (1, 2):
        requests_imported = RequestsDynamic(
            debug=parsed_args.debug, forceInteraction=(not parsed_args.non_interactive), silent=(pkgLoop == 1)
        )
        yaml_imported = YAMLDynamic(
            debug=parsed_args.debug, forceInteraction=(not parsed_args.non_interactive), silent=(pkgLoop == 1)
        )
        dotenv_imported = DotEnvDynamic(
            debug=parsed_args.debug, forceInteraction=(not parsed_args.non_interactive), silent=(pkgLoop == 1)
        )
        InstallerLogger.debug(f"Imported requests: {requests_imported}")
        InstallerLogger.debug(f"Imported yaml: {yaml_imported}")
        InstallerLogger.debug(f"Imported dotenv: {dotenv_imported}")
        if (not all((requests_imported, yaml_imported, dotenv_imported))) and (pkgLoop != 1):
            InstallerLogger.error("Missing one or more required libraries")
            sys.exit(1)

    try:
        # note: this will fail if the .env.example files are not present in config/ as we use them to map the .env files
        InstallerLogger.start("Initializing Internal Malcolm Configs") # fmt: skip
        malcolm_config = MalcolmConfig()
        InstallerLogger.end("Initializing Internal Malcolm Configs", InstallerResult.SUCCESS) # fmt: skip
    except Exception as e:
        import traceback

        InstallerLogger.error(f"Failed to initialize MalcolmConfig: {e}") # fmt: skip
        InstallerLogger.debug(f"Error: {e}\n{traceback.format_exc()}") # fmt: skip
        sys.exit(1)

    # create UI implementation early so we can use it for all user interactions
    try:
        InstallerLogger.start("Initializing User Interface") # fmt: skip
        ui_impl = create_ui_implementation(presentation_mode, ui_mode_flag, maximize=bool(getattr(parsed_args, "maximize", False)))
        InstallerLogger.end("Initializing User Interface", InstallerResult.SUCCESS, "UI initialized") # fmt: skip
    except Exception as e:
        InstallerLogger.error(f"Failed to create UI implementation: {e}") # fmt: skip
        sys.exit(1)

    try:
        # the configuration file, if provided, must be a docker-compose file
        if parsed_args.malcolmComposeFile:
            if not os.path.isfile(parsed_args.malcolmComposeFile):
                InstallerLogger.error(f"Configuration file not found: {parsed_args.malcolmComposeFile}")
                sys.exit(2)
            if not IsDockerComposeFile(parsed_args.malcolmComposeFile):
                InstallerLogger.error(
                    f"{parsed_args.malcolmComposeFile} must be a docker-compose YAML file "
                    "(to deploy Malcolm on Kubernetes, use the Malcolm Helm chart: https://github.com/idaholab/Malcolm-Helm)"
                )
                sys.exit(2)

        InstallerLogger.start("Spawning Platform-specific Installer")
        platform_installer = get_platform_installer(
            ui_impl,
            parsed_args.debug,
            control_flow,
        )
        InstallerLogger.end(
            "Spawning Platform-specific Installer",
            InstallerResult.SUCCESS,
            f"Detected {SYSTEM_INFO['platform_name']}",
        )
    except Exception as e:
        InstallerLogger.error(f"Failed to determine platform: {e}")
        sys.exit(1)

    try:
        install_context = InstallContext()
        install_context.initialize_for_platform(get_platform_name())
        # reflect CLI-driven control flow in context for UI summaries
        try:
            install_context.config_only = configuration_only_run(control_flow, parsed_args)
            if install_context.config_only:
                install_context.set_value(KEY_INSTALLATION_ITEM_AUTO_TWEAKS, False)
        except Exception:
            pass
    except Exception as e:
        InstallerLogger.error(f"Failed to spawn installation context: {e}")
        sys.exit(1)

    # Early artifact resolution/handling (fast-path); exits early when handled. Extracting a Malcolm
    #   tarball or loading an images archive is part of installing, so a configuration-only run
    #   (--configure, including --auth and --configure --dry-run) leaves them alone, even when one
    #   is found next to the installer (e.g., an archive built in a development checkout)
    if parsed_args.configOnly:
        named = [str(x) for x in (parsed_args.mfile, parsed_args.ifile) if x and os.path.isfile(str(x))]
        if named:
            InstallerLogger.warning(
                f"Ignoring {', '.join(os.path.basename(x) for x in named)}: --configure only configures Malcolm "
                "(run the installer without it to extract a Malcolm tarball or load container images)"
            )
        handled, sel_m, sel_i, sel_path, cfg_override = False, None, None, None, None
    else:
        handled, sel_m, sel_i, sel_path, cfg_override = decide_and_handle_artifacts(
            parsed_args, ui_impl, malcolm_config, control_flow, ORIG_PATH
        )
    if handled:
        if sel_path and os.path.isdir(sel_path):
            new_installer_py = os.path.join(sel_path, os.path.join('scripts', SCRIPT_NAME))
            if os.path.isfile(new_installer_py):
                # exec the new installer and abandon this one (replace the process)
                cleaned_argv = remove_malcolm_file_args(sys.argv[1:])
                # something bogus that doesn't exist for --malcolm-file, so the new installer knows
                #   the tarball is handled and doesn't look for anything; the images archive chosen
                #   here (if any) goes by its path, for its installation steps to load (bogus too
                #   when there's none, so it isn't asked about again)
                cleaned_argv.extend(["--malcolm-file", secrets.token_hex(32)])
                cleaned_argv.extend(["--image-file", os.path.abspath(sel_i) if sel_i else secrets.token_hex(32)])
                # what this one logged (held back by the terminal UIs until the end) would go with it
                InstallerLogger.flush_buffer_to_console()
                os.execv(sys.executable, [sys.executable, new_installer_py, *cleaned_argv])
        return

    if sel_i:
        install_context.image_archive = sel_i

    if cfg_override:
        dirs.output_dir = cfg_override

    if parsed_args.importMalcolmConfigFile:
        imported_config_file = parsed_args.importMalcolmConfigFile

    # check if input environment directory was specified via --environment-dir-input
    if parsed_args.configDirInput:
        dirs.input_dir = parsed_args.configDirInput
    else:
        dirs.input_dir = get_default_config_dir()

    # check if output environment directory was specified via --environment-dir or -e
    if parsed_args.configDir:
        dirs.output_dir = parsed_args.configDir
    else:
        dirs.output_dir = get_default_config_dir()

    if getattr(parsed_args, "authOnly", False) and not glob.glob(os.path.join(dirs.output_dir, "*.env")):
        InstallerLogger.error(
            f"There's no Malcolm configuration in {dirs.output_dir} yet. Run ./scripts/configure first, "
            "then ./scripts/auth_setup (or install.py --auth) to change its authentication."
        )
        sys.exit(1)

    # Handle config directory setup based on presentation mode
    env_dir_to_load = None
    if presentation_mode == PresentationMode.MODE_GUI:
        # GUI mode: optionally skip the ingest dialog when CLI flags are explicit
        skip_config_ingest = (
            parsed_args.use_defaults
            or (parsed_args.loadExistingEnv is not None)
            or (parsed_args.importMalcolmConfigFile is not None)
        )
        if skip_config_ingest:
            # this returns (success, env_dir_to_load); the tuple itself is always truthy
            success, env_dir_to_load = handle_config_directories_tui_mode(
                malcolm_config,
                ui_impl,
                parsed_args.non_interactive,
                parsed_args.use_defaults,
                parsed_args.loadExistingEnv,
                parsed_args.importMalcolmConfigFile is not None,
                dirs,
                no_write=control_flow.is_dry_run(),
            )
            if not success:
                InstallerLogger.error("Failed to setup configuration directories.")
                sys.exit(1)
        else:
            # GUI mode: ask with GUI dialogs (reads from dirs.input_dir, saves to dirs.output_dir)
            success, env_dir_to_load = handle_config_directories_gui_mode(
                dirs,
                no_write=control_flow.is_dry_run(),
                root=ui_impl.root() if hasattr(ui_impl, "root") else None,
            )
            if not success:
                InstallerLogger.error("Config directory setup cancelled by user.")
                sys.exit(1)
    else:
        # TUI/DUI/Silent modes: use traditional flow
        success, env_dir_to_load = handle_config_directories_tui_mode(
            malcolm_config,
            ui_impl,
            parsed_args.non_interactive,
            parsed_args.use_defaults,
            parsed_args.loadExistingEnv,
            parsed_args.importMalcolmConfigFile is not None,
            dirs,
            no_write=control_flow.is_dry_run(),
        )
        if not success:
            InstallerLogger.error("Failed to setup configuration directories.")
            sys.exit(1)

    # an imported settings file changes what it sets: everything it doesn't set (left out, as by a
    #   file from an older Malcolm or a hand-written one, or outside its --settings-scope) keeps its
    #   value from the existing configuration, loaded beneath the file, so it's written back as it
    #   was and provisioning acts on the real values rather than defaults. A complete export sets
    #   everything, so it isn't affected; to apply a file over the defaults instead, import it into
    #   an empty configuration directory.
    if (parsed_args.importMalcolmConfigFile is not None) and (env_dir_to_load is None):
        for candidate in (dirs.output_dir, dirs.input_dir):
            if candidate and glob.glob(os.path.join(candidate, "*.env")):
                env_dir_to_load = candidate
                InstallerLogger.info(
                    f"Settings the imported file doesn't set keep their values from the existing configuration in {candidate}"
                )
                break

    # load the imported settings file, existing .env and compose files, and ISO defaults together
    missing_items, settings_handler = load_configuration_sources(
        malcolm_config,
        install_context,
        imported_config_file,
        bool(parsed_args.configOnly or install_context.config_only),
        env_dir_to_load,
        parsed_args.malcolmComposeFile,
        settings_password=settings_password_for_import(parsed_args, imported_config_file, ui_impl),
        settings_scope=SettingsScope.parse(getattr(parsed_args, "settingsScope", None)),
    )
    if getattr(parsed_args, "authOnly", False):
        malcolm_config.enable_auth_only(auth_context_note(malcolm_config))

    if missing_items:
        # report settings file items that weren't in the file
        if missing_items["missing_configuration"]:
            count = len(missing_items["missing_configuration"])
            if env_dir_to_load:
                InstallerLogger.info(f"{count} configuration item(s) aren't in the settings file; they keep their values from the existing configuration (or their defaults where it has none)") # fmt: skip
            else:
                InstallerLogger.warning(f"{count} configuration item(s) aren't in the settings file, so they use their defaults") # fmt: skip
            if parsed_args.debug:
                for item_key in missing_items["missing_configuration"]:
                    item = malcolm_config.get_item(item_key)
                    InstallerLogger.debug(f'  {item_key}: using "{str(item.get_value())}"')
        if missing_items["missing_installation"]:
            InstallerLogger.warning(f"Found {len(missing_items['missing_installation'])} installation items missing from settings file, using defaults") # fmt: skip
            if parsed_args.debug:
                for item_key in missing_items["missing_installation"]:
                    InstallerLogger.debug(f"  {item_key}: using default")

    # Configuration gathering user input (conditional on presentation mode)
    if presentation_mode in [PresentationMode.MODE_TUI, PresentationMode.MODE_DUI, PresentationMode.MODE_GUI]:
        # Interactive: settings -> required-settings check -> installation options -> summary. "Back
        #   to Settings" on the summary returns to the settings with every change kept, then goes
        #   through the rest again (installation options keep their answers).
        while True:
            if not run_interactive_configuration(ui_impl, malcolm_config, install_context, parsed_args.debug):
                return

            if not install_context.config_only:
                # attach runtime source so InstallContext can compute visibility without UI logic
                try:
                    install_context.attach_runtime_source(malcolm_config)
                except Exception:
                    pass
                # attach platform probes for docker/compose availability
                try:
                    install_context.attach_platform_probe(platform_installer)
                except Exception:
                    pass
                install_context = ui_impl.gather_install_options(platform_installer, malcolm_config, install_context)

            if install_context is None:
                InstallerLogger.info("Installation cancelled by user.") # fmt: skip
                return

            # Surface unsupported local host memory before exporting or saving settings.
            show_host_memory_warning(malcolm_config, ui_impl, presentation_mode)

            # Final summary and confirmation
            try:
                choice = SummaryChoice.from_result(
                    ui_impl.show_final_configuration_summary(
                        malcolm_config,
                        dirs.output_dir,
                        install_context,
                        is_dry_run=control_flow.is_dry_run(),
                    )
                )
            except Exception as e:
                InstallerLogger.error(f"Failed to render final configuration summary: {e}")
                choice = SummaryChoice.CANCEL

            if choice == SummaryChoice.BACK:
                InstallerLogger.info("Returning to the configuration settings.")
                continue

            # clear terminal after closing the confirmation to present a clean post-UI view
            ClearScreen()

            if choice != SummaryChoice.PROCEED:
                InstallerLogger.end(
                    "INSTALLER",
                    InstallerResult.SKIPPED,
                    "Installation cancelled by user at confirmation.",
                )
                return
            break

    else:
        # Silent/non-interactive: enforce validation before proceeding
        issues = validate_required(malcolm_config, include_admin_account=False)
        if issues:
            summary = format_validation_summary(issues)
            InstallerLogger.error(summary)
            sys.exit(2)
        # without an administrator account the configuration is still saved; start() asks for one.
        #   A run limited to the configuration scope leaves authentication alone, so it doesn't warn.
        if (SettingsScope.parse(getattr(parsed_args, "settingsScope", None)) != SettingsScope.CONFIG) and (
            admin_issues := admin_account_issues(malcolm_config)
        ):
            InstallerLogger.warning(
                "No administrator account is configured ("
                + "; ".join(f"{i.label}: {i.message}" for i in admin_issues)
                + "). Malcolm won't start without one: ./scripts/start asks for it when run from a terminal, "
                + "or set one with ./scripts/auth_setup."
            )

        # Surface unsupported local host memory before exporting or saving settings.
        show_host_memory_warning(malcolm_config, ui_impl, presentation_mode)

    # Generate configuration files after configuration steps complete
    InstallerLogger.info(
        control_flow.would(f"save configuration to {dirs.output_dir}")
        if not control_flow.should_write_files()
        else f"Configuration will be saved to {dirs.output_dir}"
    )
    def save_configuration() -> bool:
        """Write the configuration and what authentication needs; False (logged) if it couldn't be saved."""

        # if we imported a configuration from a .json/.yaml file earlier, its "raw" section holds the
        # .env files it was exported from. restoring them preserves the user's other settings/comments
        # that are in the .env files but are not known by MalcolmConfig
        raw_envs = settings_handler.loaded_raw if settings_handler else None

        # the identity files from an encrypted settings file are checked before anything is written
        if settings_handler and settings_handler.loaded_identity:
            try:
                restore_identity(settings_handler.loaded_identity, get_malcolm_dir(), dry_run=True)
            except Exception as e:
                saved["error"] = f"The settings file's identity files can't be used, no files were changed: {e}"
                InstallerLogger.error(saved["error"])
                return False

        # write the raw restore, the configuration, and any --extra settings all or nothing
        try:
            env_mapper = malcolm_config.get_env_mapper()
            write_configuration_files(
                malcolm_config,
                dirs.output_dir,
                raw_envs=raw_envs,
                extras=getattr(parsed_args, "extraSettings", None),
                # --auth writes only authentication's variables
                env_var_filter=(
                    (lambda file_name, variable: env_var_is_auth(file_name, variable, env_mapper))
                    if malcolm_config.auth_only
                    else None
                ),
            )
        except Exception as e:
            saved["error"] = f"Failed to save configuration to {dirs.output_dir}, no files were changed: {e}"
            InstallerLogger.error(saved["error"])
            return False

        # the compose files hold settings too (restart policy, open ports, storage paths, Traefik, ...),
        #   so they're updated right after the .env files, before the slower steps below: a save that's
        #   interrupted while certificates are being made leaves the two matching, rather than new .env
        #   files beside an old compose file that the next run would read back and keep
        if update_compose_files(
            malcolm_config, dirs.output_dir, parsed_args.malcolmComposeFile, platform_installer, install_context
        ) == InstallerResult.FAILURE:
            saved["error"] = f"The .env files in {dirs.output_dir} were saved, but the compose files could not be updated"
            InstallerLogger.error(saved["error"])
            return False
        install_context.compose_files_updated = True

        # Adjust ownership if running as root
        puid = malcolm_config.get_value(KEY_CONFIG_ITEM_PROCESS_USER_ID) or SYSTEM_INFO.get(
            "recommended_nonroot_uid", 0
        )
        pgid = malcolm_config.get_value(KEY_CONFIG_ITEM_PROCESS_GROUP_ID) or SYSTEM_INFO.get(
            "recommended_nonroot_gid", 0
        )
        needs_config_chown = bool(
            (SYSTEM_INFO.get('platform_name') in ("linux", "macos")) and (os.getuid() == 0) and puid and pgid
        )

        # the identity files from an encrypted settings file (certificates, users, accounts) go in
        #   before provisioning, so it sees them as present; regenerate requests still apply after
        if settings_handler and settings_handler.loaded_identity:
            try:
                restored = restore_identity(
                    settings_handler.loaded_identity,
                    get_malcolm_dir(),
                    owner=(int(puid), int(pgid)) if needs_config_chown else None,
                )
                InstallerLogger.info(f"Restored {len(restored)} identity file(s) from the settings file")
            except Exception as e:
                # nothing is provisioned on top of an identity that didn't go in (restore_identity
                #   replaces the files as a set, so the previous ones are still in place)
                saved["error"] = (
                    f"The configuration was saved to {dirs.output_dir}, but the identity files from the "
                    f"settings file could not be restored (the existing ones were left as they were): {e}"
                )
                InstallerLogger.error(saved["error"])
                return False

        # certificates, internal passwords, etc. that the configuration needs and doesn't have yet
        #   (files outside the config directory get their ownership set here; the config directory's
        #   is set below)
        provisioning_failures.extend(
            failed_provisioning_steps(
                provision_auth_files(
                    malcolm_config,
                    dirs.output_dir,
                    owner=(int(puid), int(pgid)) if needs_config_chown else None,
                )
            )
        )

        if needs_config_chown:
            InstallerLogger.info(f"Setting ownership of {dirs.output_dir} directory to {puid}:{pgid}...")
            try:
                ChownRecursive(dirs.output_dir, puid, pgid)
            except Exception as e:
                InstallerLogger.warning(f"Could not change ownership of config directory: {e}")

        try:
            touch(MalcolmCfgRunOnceFile)
            if needs_config_chown:
                os.chown(MalcolmCfgRunOnceFile, int(puid), int(pgid))
        except Exception:
            pass

        # export the configuration just saved (its .env files and identity files), if asked to
        if parsed_args.exportMalcolmConfigFile is not None:
            handle_config_export(parsed_args, malcolm_config, install_context, ui_impl)
        return True


    if control_flow.is_dry_run():
        if settings_handler and settings_handler.loaded_identity:
            for path in restore_identity(settings_handler.loaded_identity, get_malcolm_dir(), dry_run=True):
                InstallerLogger.info(f"Dry run: would restore {path} from the settings file")
        provision_auth_files(malcolm_config, dirs.output_dir, dry_run=True)
        provision_auth_files(malcolm_config, dirs.output_dir, dry_run=True, phase='containers')
        if parsed_args.exportMalcolmConfigFile is not None:
            handle_config_export(parsed_args, malcolm_config, install_context, ui_impl)

    # Run installation steps (dry-run skips body; config-only skips install steps)
    if control_flow.is_dry_run():
        InstallerLogger.info("Dry run: executing no-op pass over installation steps for reporting only") # fmt: skip

    def run_installation():
        ok = platform_installer.run_installation(
            malcolm_config,
            dirs.output_dir,
            install_context,
            parsed_args.malcolmComposeFile,
        )
        # changes that need a reboot (installing Docker, the docker group, limits, kernel
        #   parameters): say so last, in the log and to the user in every interactive UI
        restart_reasons = list(getattr(platform_installer, "restart_reasons", None) or [])
        if ok and restart_reasons:
            notice = format_restart_notice(restart_reasons)
            InstallerLogger.warning(notice)
            if (ui_impl is not None) and presentation_mode in (
                PresentationMode.MODE_TUI,
                PresentationMode.MODE_DUI,
                PresentationMode.MODE_GUI,
            ):
                ui_impl.display_warning(notice)
        return ok

    def finished_text():
        if getattr(platform_installer, "restart_reasons", None):
            return "Finished. Reboot this system before starting Malcolm."
        return "Finished. Click Close to finish up."

    saved = {"ok": True, "error": None}
    provisioning_failures: List[str] = []

    def save_and_install():
        # save the configuration (with certificates, passwords, ...), run the installation steps
        #   (only the files they write, for --configure), then the authentication steps that need
        #   Malcolm's images (e.g., OpenSearch's keystore)
        saved["ok"] = save_configuration()
        if not saved["ok"]:
            return False
        ok = run_installation()
        if ok:
            provisioning_failures.extend(
                run_container_provisioning(malcolm_config, dirs.output_dir, parsed_args, platform_installer)
            )
        # a step that failed fails the run (the GUI shows it as failed, and the exit status is nonzero)
        return ok and not provisioning_failures

    if control_flow.is_dry_run():
        install_ok = run_installation()
    elif ui_impl is not None:
        # the GUI shows activity while this runs (certificates, container images, ... can take a while);
        #   the terminal UIs just run it
        if control_flow.is_config_only():
            install_ok = ui_impl.run_with_progress(
                "Saving the Configuration",
                save_and_install,
                "Saving the configuration and creating what it needs (certificates, passwords, and so on) "
                "can take a minute. Its progress is logged below.",
                finished_text="Saved. Click Close to finish up.",
            )
        else:
            install_ok = ui_impl.run_with_progress(
                "Installing Malcolm",
                save_and_install,
                "Installing Malcolm can take several minutes (installing Docker, loading or pulling container "
                "images, and so on). Its progress is logged below.",
                finished_text=finished_text,
            )
    else:
        install_ok = save_and_install()

    if not saved["ok"]:
        InstallerLogger.end("INSTALLER", InstallerResult.FAILURE, saved["error"] or "Configuration could not be saved.")
        sys.exit(1)

    if provisioning_failures:
        InstallerLogger.end(
            "INSTALLER",
            InstallerResult.FAILURE,
            f"The configuration was saved, but {'this step' if len(provisioning_failures) == 1 else 'these steps'} "
            f"failed (see the messages above): {', '.join(provisioning_failures)}. Once the problem is corrected, "
            "run ./scripts/auth_setup to complete them.",
        )
        sys.exit(1)

    # a step that failed fails the run, as the save and provisioning do above, so an unattended
    #   install (or anything else running the installer) can tell from its exit status
    if not install_ok:
        if control_flow.is_dry_run():
            failed = "Dry run: a step failed (see the messages above)"
        elif control_flow.is_config_only():
            failed = "The configuration was saved, but a step that followed failed (see the messages above)"
        else:
            failed = "Installation failed (see the messages above)"
        InstallerLogger.end("INSTALLER", InstallerResult.FAILURE, failed)
        sys.exit(1)

    # report final status according to control flow
    if control_flow.is_dry_run():
        InstallerLogger.end(
            "INSTALLER",
            InstallerResult.SKIPPED,
            "Dry run successful: skipped actual installation",
        )
    elif control_flow.is_config_only():
        InstallerLogger.end(
            "INSTALLER",
            InstallerResult.SKIPPED,
            "Configuration-only: installation steps skipped",
        )
    else:
        InstallerLogger.end(
            "INSTALLER",
            InstallerResult.SUCCESS,
            "Installation completed successfully",
        )


def _save_terminal_settings():
    """The settings of the terminal on stdin, to put back when the installer ends (or None).

    dialog changes them while it shows a box and puts them back when it ends normally. Stopped
    another way (Ctrl+C, or the installer it belongs to ending on a signal), it leaves them changed,
    and what the installer writes next (the log the terminal UIs hold back until the end) comes out
    stair-stepped, as does everything after it in that terminal.
    """
    try:
        import termios

        if sys.stdin is not None and sys.stdin.isatty():
            fd = sys.stdin.fileno()
            return fd, termios.tcgetattr(fd)
    except Exception:
        pass
    return None


def _restore_terminal_settings(saved) -> None:
    """Put back the terminal settings _save_terminal_settings saved, if something changed them."""
    if not saved:
        return
    try:
        import termios

        fd, attributes = saved
        # unchanged is the usual case; leaving it alone also keeps an installer running in the
        #   background from being stopped (SIGTTOU) for setting them
        if termios.tcgetattr(fd) == attributes:
            return
        previous = signal.signal(signal.SIGTTOU, signal.SIG_IGN) if hasattr(signal, "SIGTTOU") else None
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, attributes)
        finally:
            if previous is not None:
                signal.signal(signal.SIGTTOU, previous)
    except Exception:
        pass  # e.g., the terminal is gone (closed, so SIGHUP)


if __name__ == "__main__":
    saved_terminal = _save_terminal_settings()
    try:
        try:
            main()
        finally:
            # before anything else is written: the error below, or the log flushed after it
            _restore_terminal_settings(saved_terminal)
    except (KeyboardInterrupt, DialogCanceledException):
        # Ctrl+C, or a prompt cancelled (Cancel/Esc in the DUI and GUI, or closing a GUI dialog)
        InstallerLogger.error("Installation cancelled by user.")
        sys.exit(1)
    except Exception as e:
        import traceback

        tb = traceback.format_exc()
        # Include traceback in error log so failures are actionable without --debug
        InstallerLogger.error(f"Error executing main(): {e}\n{tb}")
        InstallerLogger.debug(f"Main debug: {e}\n{tb}")
        sys.exit(1)
    finally:
        # final safety flush for terminal UIs so buffered logs are emitted even on early returns
        try:
            InstallerLogger.flush_buffer_to_console()
            InstallerLogger.set_buffered_console(False)
        except Exception:
            pass

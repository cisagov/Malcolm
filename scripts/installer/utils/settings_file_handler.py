#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""Read and write settings (JSON/YAML) for MalcolmConfig and InstallContext."""

from scripts.installer.core.config_item import is_not_exported
from scripts.installer.utils.identity_files import collect_identity
from scripts.installer.utils.settings_crypto import (
    CRYPTOGRAPHY_MISSING,
    cryptography_available,
    decrypt_settings,
    encrypt_settings,
    is_encrypted_settings,
)
from scripts.installer.utils.settings_scope import SettingsScope, filter_env_text, item_in_scope
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_REGENERATE,
    REGENERATE_ITEM_KEYS_BY_TARGET,
)
import base64
import os
import json
import datetime
import tempfile
from pathlib import Path
from typing import Dict, Any, List, Optional

from scripts.installer.core.malcolm_config import LoadSource, MalcolmConfig, USE_DEFAULT
from scripts.installer.core.install_context import InstallContext
from scripts.installer.utils.exceptions import FileOperationError
from scripts.installer.configs.constants.installation_item_keys import (
    get_set_of_installation_item_keys,
    KEY_INSTALLATION_ITEM_AUTO_TWEAKS,
    KEY_INSTALLATION_ITEM_CONFIGURE_DOCKER_RESOURCES,
    KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING,
    KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD,
    LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT,
    LEGACY_KEY_TRY_DOCKER_REPOSITORY,
    KEY_INSTALLATION_ITEM_USE_HOMEBREW,
)
from scripts.malcolm_common import get_malcolm_version, get_main_script_path, DumpYaml, LoadYamlOrJson
from scripts.malcolm_utils import base64_decode_files_to_dir, base64_encode_files_in_dir
from scripts.installer.utils.logger_utils import InstallerLogger
from enum import Enum, Flag

CONFIG_FILE_VERSION = get_malcolm_version()

# Version of the settings file layout itself (independent of the Malcolm version that wrote it).
#   1: (no "format_version" in metadata) original layout
#   2: blank values of items that accept blanks are written as "" instead of as the item's default
SETTINGS_FILE_FORMAT_VERSION = 2

# Sentinel value for None/empty values that maintains format consistency
CONFIG_ITEM_NONE_SENTINEL = "<MALCOLM_CONFIG_NONE>"


class SettingsFileHandler:
    """Handler for loading and saving Malcolm installer settings files.

    This class coordinates between MalcolmConfig (runtime configuration) and
    InstallContext (installation decisions) to provide a unified interface
    for reading from and writing to JSON/YAML settings files.
    """

    def __init__(
        self,
        malcolm_config: MalcolmConfig,
        install_context: Optional[InstallContext] = None,
    ):
        """Initialize the settings file handler.

        Args:
            malcolm_config: MalcolmConfig instance for runtime configuration
            install_context: InstallContext instance for installation decisions (optional)
        """
        self.malcolm_config = malcolm_config
        self.install_context = install_context or InstallContext()
        # from the last load_from_file: the .env backup ("raw", limited to the scope) and the
        #   identity files (only from an encrypted file, and only for scopes that include auth)
        self.loaded_raw: Optional[Dict[str, Any]] = None
        self.loaded_identity: Optional[Dict[str, Any]] = None
        self.loaded_encrypted = False

    def load_from_file(
        self,
        settings_file_path: str,
        config_only: Optional[bool] = False,
        password: Optional[str] = None,
        scope: SettingsScope = SettingsScope.ALL,
    ) -> Dict[str, List[str]]:
        """Load configuration from JSON/YAML settings file.

        This method loads settings from a file and applies them to both the
        MalcolmConfig and InstallContext instances. It returns information about
        any settings that were missing and used default values.

        Args:
            settings_file_path: Path to the settings file (JSON or YAML)
            config_only: Skip the installation section
            password: Password for an encrypted settings file
            scope: Which part of the configuration to import (settings outside it are ignored)

        Returns:
            Dictionary with keys 'missing_configuration' and 'missing_installation'
            containing lists of missing items that used defaults

        Raises:
            FileOperationError: If file cannot be read or parsed
            ConfigValueValidationError: If settings contain invalid values
        """
        settings_path = Path(settings_file_path)
        if not settings_path.exists():
            raise FileOperationError(f"Settings file not found: {settings_file_path}")

        # parse the file
        settings_data = self._parse_settings_file(settings_path)

        if not isinstance(settings_data, dict):
            raise FileOperationError(f"Settings file must contain a dictionary/object at root level: {settings_file_path}")

        self.loaded_encrypted = is_encrypted_settings(settings_data)
        if self.loaded_encrypted:
            settings_data = decrypt_settings(settings_data, password)
        self.loaded_raw = None
        self.loaded_identity = None

        missing_items = {"missing_configuration": [], "missing_installation": []}

        format_version = (settings_data.get("metadata") or {}).get("format_version", 1)
        if isinstance(format_version, int) and format_version > SETTINGS_FILE_FORMAT_VERSION:
            InstallerLogger.warning(
                f"{settings_path.name} uses settings file format {format_version}, newer than this installer's "
                f"({SETTINGS_FILE_FORMAT_VERSION}); some settings may not be read correctly"
            )

        # The "configuration" section takes precedence over the .env backup in the "raw" section,
        #   which fills in anything the configuration section doesn't have (e.g., settings that an
        #   older installer didn't export). Both are loaded together so the dependency rules run once.
        with self.malcolm_config.bulk_load():
            configuration_section = settings_data.get("configuration", {})
            if isinstance(configuration_section, dict):
                missing_items["missing_configuration"] = self._load_configuration_section(
                    configuration_section, settings_path.name, scope
                )
            raw_section = settings_data.get("raw", {})
            if isinstance(raw_section, dict) and raw_section:
                self.loaded_raw = self._scoped_raw(raw_section, scope)
                if self.loaded_raw:
                    self._load_raw_section(self.loaded_raw)
            if ("regenerate" in settings_data) and scope.includes_auth:
                self._load_regenerate_list(settings_data.get("regenerate"), settings_path.name)

        if scope.includes_auth and isinstance(settings_data.get("identity"), dict) and settings_data["identity"]:
            if self.loaded_encrypted:
                self.loaded_identity = settings_data["identity"]
            else:
                InstallerLogger.warning(
                    f"Ignoring the identity files in {settings_path.name}: "
                    "they're only used from an encrypted settings file"
                )

        # process installation section
        if (not config_only) and scope.includes_config:
            installation_section = settings_data.get("installation", {})
            if isinstance(installation_section, dict):
                missing_items["missing_installation"] = self._load_installation_section(installation_section)

        return missing_items

    def save_to_file(
        self,
        settings_file_path: str,
        file_format: str = "auto",
        config_only: Optional[bool] = False,
        include_raw_envs: Optional[bool] = True,
        scope: SettingsScope = SettingsScope.ALL,
        password: Optional[str] = None,
        include_identity: bool = True,
        malcolm_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Save current configuration to JSON/YAML settings file.

        Args:
            settings_file_path: Path where to save the settings file
            file_format: Format to use ('json', 'yaml', or 'auto' to detect from extension)
            config_only: Leave out the installation section
            include_raw_envs: Include the .env backup ("raw")
            scope: Which part of the configuration to export
            password: Encrypt the file with this password (needs the cryptography package; without
                      it the file is written unencrypted, with a warning)
            include_identity: For an encrypted export whose scope includes auth, also include the
                              identity files from malcolm_path (certificates, users, accounts)
            malcolm_path: The Malcolm directory the identity files are read from

        Returns:
            {"encrypted": bool, "identity_files": int}

        Raises:
            FileOperationError: If file cannot be written
        """
        settings_path = Path(settings_file_path)

        # determine output format
        if file_format == "auto":
            if settings_path.suffix.lower() in [".yml", ".yaml"]:
                file_format = "yaml"
            else:
                file_format = "json"

        # build settings structure
        settings_data = self._build_settings_data(
            include_installation_items=(not config_only) and scope.includes_config, scope=scope
        )
        settings_data["metadata"]["scope"] = scope.value

        if (
            include_raw_envs
            and (raw_env_dir := (self.malcolm_config.config_dir_written or self.malcolm_config.config_dir_loaded))
            and os.path.isdir(raw_env_dir)
        ):
            settings_data["raw"] = self._scoped_raw(base64_encode_files_in_dir(raw_env_dir, "*.env"), scope)

        result = {"encrypted": False, "identity_files": 0}
        if password and not cryptography_available():
            InstallerLogger.warning(f"{CRYPTOGRAPHY_MISSING}; writing {settings_path.name} unencrypted instead")
            password = None
        if password:
            if include_identity and scope.includes_auth and malcolm_path:
                settings_data["identity"] = collect_identity(malcolm_path)
                result["identity_files"] = len(settings_data["identity"])
            settings_data = encrypt_settings(settings_data, password)
            result["encrypted"] = True
        elif scope.includes_auth:
            InstallerLogger.warning(
                f"{settings_path.name} isn't encrypted, and it holds passwords and other secrets in plain text"
            )

        # write to file
        try:
            settings_path.parent.mkdir(parents=True, exist_ok=True)

            if file_format == "yaml":
                DumpYaml(settings_data, settings_path)

            else:  # json
                file_format = "json"
                with open(settings_path, "w") as f:
                    json.dump(settings_data, f, indent=2, sort_keys=True)

            if result["encrypted"] or scope.includes_auth:
                os.chmod(settings_path, 0o600)
            InstallerLogger.debug(f"Settings saved to {settings_file_path} {config_only=} {scope=} {result=}")
        except Exception as e:
            raise FileOperationError(f"Failed to write settings file {settings_file_path}: {e}")
        return result

    def generate_default_export_filename(self, file_format: str = "json") -> str:
        """Generate a default export filename with timestamp.

        Args:
            file_format: File format to use ('json' or 'yaml')

        Returns:
            Generated filename with timestamp
        """
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        extension = "yaml" if file_format == "yaml" else "json"
        return f"malcolm-config_{timestamp}.{extension}"

    def get_template(self) -> Dict[str, Any]:
        """Generate a template settings file structure with all available options.

        Returns:
            Dictionary representing the complete settings file structure with defaults and descriptions
        """
        template = {
            "metadata": {
                "description": "Malcolm installer configuration file",
                "version": CONFIG_FILE_VERSION,
                "usage": f"Run installer with: {os.path.basename(get_main_script_path())} --import-config <path_to_this_file>",
            },
            "configuration": {},
            "installation": {},
        }

        # add all configuration items with their defaults and descriptions
        for key, item in self.malcolm_config.get_all_config_items().items():
            template["configuration"][key] = {
                "value": item.default_value,
                "description": item.metadata.get("help", "No description available"),
                "type": (type(item.default_value).__name__ if item.default_value is not None else "any"),
            }

        # add installation items with defaults
        installation_keys = get_set_of_installation_item_keys()
        installation_defaults = self._get_installation_defaults()

        for key in installation_keys:
            if key in installation_defaults:
                value, description = installation_defaults[key]
                template["installation"][key] = {
                    "value": value,
                    "description": description,
                    "type": type(value).__name__ if value is not None else "any",
                }
            else:
                template["installation"][key] = {
                    "value": None,
                    "description": "Installation option (see documentation)",
                    "type": "any",
                }

        return template

    def _parse_settings_file(self, settings_path: Path) -> Dict[str, Any]:
        """Parse settings file content based on format detection.

        Args:
            settings_path: Path to the settings file

        Returns:
            Parsed settings data as dictionary

        Raises:
            FileOperationError: If file cannot be parsed
        """
        try:
            data, _ = LoadYamlOrJson(settings_path)
            return data
        except Exception as e:
            raise FileOperationError(f"Failed to parse settings file {settings_path}: {e}")

    def _scoped_raw(self, raw_section: Dict[str, Any], scope: SettingsScope) -> Dict[str, Any]:
        """The raw section's .env files, limited to the variables in scope."""
        if scope == SettingsScope.ALL:
            return raw_section
        env_mapper = self.malcolm_config.get_env_mapper()
        scoped = {}
        for file_name, encoded in raw_section.items():
            try:
                text = base64.b64decode(str(encoded)).decode("utf-8")
            except Exception:
                continue
            filtered = filter_env_text(text, os.path.basename(file_name), scope, env_mapper)
            if filtered is not None:
                scoped[file_name] = base64.b64encode(filtered.encode("utf-8")).decode("ascii")
        return scoped

    def _load_configuration_section(
        self,
        configuration_section: Dict[str, Any],
        file_name: str = "",
        scope: SettingsScope = SettingsScope.ALL,
    ) -> List[str]:
        """Load configuration section and apply to MalcolmConfig (inside a bulk_load).

        Args:
            configuration_section: Configuration settings from file
            file_name: Settings file name, for the log

        Returns:
            List of configuration keys that were missing and used defaults
        """
        missing_configuration = []

        # apply settings to MalcolmConfig (normalization and validation are done by MalcolmConfig)
        for key, value in configuration_section.items():
            if not item_in_scope(key, scope):
                continue
            if self.malcolm_config.get_item(key) is not None:
                # the sentinel means the exported value was empty, i.e., the item's default
                self.malcolm_config.load_value(
                    key,
                    USE_DEFAULT if value == CONFIG_ITEM_NONE_SENTINEL else value,
                    LoadSource.SETTINGS_FILE,
                    detail=file_name,
                )
            else:
                InstallerLogger.warning(f"Unknown configuration item in settings file: {key}")

        # identify configuration items absent from the settings file, which use defaults
        for item_key, item in self.malcolm_config.get_all_config_items().items():
            # write-only and one-shot items are never exported, so their absence isn't worth reporting
            if (item_key not in configuration_section) and item_in_scope(item_key, scope) and not is_not_exported(item):
                missing_configuration.append(item_key)
                InstallerLogger.debug(
                    "Configuration item "
                    f"{item_key} not found in settings file, using default: "
                    f"{self.malcolm_config.loggable_value(item_key, item.get_value())}"
                )

        return missing_configuration

    def _load_raw_section(self, raw_section: Dict[str, Any]) -> None:
        """Load the .env files backed up in the "raw" section (inside a bulk_load).

        These have lower precedence than the "configuration" section, so they only fill in items
        it doesn't cover.
        """
        with tempfile.TemporaryDirectory(prefix="malcolm-raw-env-") as raw_dir:
            if base64_decode_files_to_dir(raw_section, raw_dir, "*.env"):
                self.malcolm_config.load_from_env_files(raw_dir, source=LoadSource.SETTINGS_FILE_RAW)

    def _load_installation_section(self, installation_section: Dict[str, Any]) -> List[str]:
        """Load installation section and apply to InstallContext.

        Args:
            installation_section: Installation settings from file

        Returns:
            List of installation keys that were missing and used defaults
        """
        missing_installation = []
        installation_section = self._translate_legacy_installation_keys(installation_section)

        # apply installation settings directly to InstallContext.items
        for key, value in installation_section.items():
            if key in self.install_context.items:
                try:
                    # Skip sentinel values (leave as default None/empty)
                    if value == CONFIG_ITEM_NONE_SENTINEL:
                        InstallerLogger.debug(f"Skipping installation item {key} (sentinel value)")
                        continue
                    # delegate normalization/validation to InstallContext
                    self.install_context.set_item_value(key, value)
                    InstallerLogger.debug(f"Set installation item {key} = {value}")
                except Exception as e:
                    InstallerLogger.warning(f"Failed to set installation item {key}: {e}")
            else:
                InstallerLogger.warning(f"Unknown installation item in settings file: {key}")

        # identify installation items that weren't set
        for key in self.install_context.items.keys():
            if key not in installation_section:
                missing_installation.append(key)
                InstallerLogger.debug(f"Installation item {key} not found in settings file, using default")

        return missing_installation

    def _translate_legacy_installation_keys(self, installation_section: Dict[str, Any]) -> Dict[str, Any]:
        """Turn the Docker installation settings that dockerInstallMethod replaced on Linux
        (tryDockerRepository, tryDockerConvenienceScript, and installDockerIfMissing where it's no
        longer an item) into the equivalent dockerInstallMethod. Files saved before also have a
        dockerInstallMethod, but the installer never read it, so the old settings win."""
        from scripts.installer.configs.constants.enums import docker_install_method_from_legacy

        section = dict(installation_section or {})
        legacy_keys = [LEGACY_KEY_TRY_DOCKER_REPOSITORY, LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT]
        if KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING not in self.install_context.items:
            legacy_keys.append(KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING)
        legacy = {key: section.pop(key) for key in legacy_keys if key in section}
        if legacy and KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD in self.install_context.items:
            method = docker_install_method_from_legacy(
                legacy.get(KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING),
                legacy.get(LEGACY_KEY_TRY_DOCKER_REPOSITORY),
                legacy.get(LEGACY_KEY_TRY_DOCKER_CONVENIENCE_SCRIPT),
            )
            section[KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD] = method.value
            InstallerLogger.info(
                f"Settings file uses older Docker installation settings ({', '.join(sorted(legacy))}); "
                f"using Docker Installation Method {method.value}"
            )
        return section

    def _load_regenerate_list(self, targets: Any, file_name: str) -> None:
        """A settings file's "regenerate" list (e.g., ["webcerts", "postgres"]) asks this run to replace
        those generated certificates or passwords, like the one-shot authRegenerate* settings. It's
        honored on import and never exported, so re-importing an exported file regenerates nothing.
        Listing internal passwords counts as agreeing to replace ones a database may already use."""
        if not isinstance(targets, list):
            InstallerLogger.warning(f'Ignoring "regenerate" in {file_name}: it should be a list')
            return
        requested = False
        for target in targets:
            item_key = REGENERATE_ITEM_KEYS_BY_TARGET.get(str(target).strip().lower())
            if item_key is None:
                InstallerLogger.warning(
                    f'Unknown "regenerate" entry in {file_name}: {target} '
                    f"(expected one of {', '.join(REGENERATE_ITEM_KEYS_BY_TARGET)})"
                )
                continue
            self.malcolm_config.load_value(item_key, True, LoadSource.SETTINGS_FILE, detail=f"{file_name} regenerate")
            requested = True
        if requested:
            self.malcolm_config.load_value(
                KEY_CONFIG_ITEM_AUTH_REGENERATE, True, LoadSource.SETTINGS_FILE, detail=f"{file_name} regenerate"
            )

    def _build_settings_data(
        self, include_installation_items: bool, scope: SettingsScope = SettingsScope.ALL
    ) -> Dict[str, Any]:
        """Build the settings data structure for saving.

        Args:
            include_installation_items: Whether to include installation section

        Returns:
            Settings data structure ready for serialization
        """
        settings_data = {
            "configuration": {},
            "metadata": {
                "generated_by": "Malcolm Installer",
                "timestamp": datetime.datetime.now().isoformat(),
                "version": CONFIG_FILE_VERSION,
                "format_version": SETTINGS_FILE_FORMAT_VERSION,
            },
        }

        # add ALL configuration items from MalcolmConfig.items dictionary
        for key, item in self.malcolm_config.get_all_config_items().items():
            # a write-only item's value is a new secret to store (e.g., an administrator password,
            #   kept only as a hash), and a one-shot item is a request for one run (e.g., regenerate
            #   a certificate); neither is part of the configuration, but either can be imported
            if is_not_exported(item) or not item_in_scope(key, scope):
                continue
            value = item.get_value()

            # a blank the user chose is a real value for items that accept blanks
            if item.accept_blank and isinstance(value, str) and value == "":
                settings_data["configuration"][key] = value
                continue

            # if current value is None/empty but default_value is valid, use the default
            if (value is None or (isinstance(value, str) and value == "")) and (
                item.default_value is not None
                and not (isinstance(item.default_value, str) and item.default_value == "")
            ):
                value = item.default_value

            # if value is still None/empty, use sentinel value for format consistency
            if value is None or (isinstance(value, str) and value == ""):
                value = CONFIG_ITEM_NONE_SENTINEL

            # convert enum values to serializable strings
            value = self._serialize_value(value)
            settings_data["configuration"][key] = value

        # optionally add installation items
        if include_installation_items:
            settings_data["installation"] = self._get_installation_section()

        return settings_data

    def _get_installation_section(self) -> Dict[str, Any]:
        """Get the installation section from current InstallContext.

        Returns:
            Installation settings dictionary
        """
        installation_section = {}

        # Export ALL installation items from InstallContext.items
        for key, item in self.install_context.items.items():
            value = item.get_value()

            # if current value is None/empty but default_value is valid, use the default
            if (value is None or (isinstance(value, str) and value == "")) and (
                item.default_value is not None
                and not (isinstance(item.default_value, str) and item.default_value == "")
            ):
                value = item.default_value

            # if value is still None/empty, use sentinel value for format consistency
            if value is None or (isinstance(value, str) and value == ""):
                value = CONFIG_ITEM_NONE_SENTINEL

            # convert enum values to serializable strings
            value = self._serialize_value(value)
            installation_section[key] = value

        return installation_section

    def _serialize_value(self, value: Any) -> Any:
        """Serialize values for settings export.

        - For Enum members, return `.value` (or `.name` for Flag for readability).
        - All other values pass through unchanged.
        """
        if isinstance(value, Enum):
            if isinstance(value, Flag):
                return value.name
            return value.value
        return value

    # Note: deserialization is delegated to MalcolmConfig and InstallContext

    def _get_installation_field_mapping(self) -> Dict[str, str]:
        """Get mapping between installation item keys and InstallContext field names.

        Returns:
            Dictionary mapping installation keys to InstallContext field names
        """
        return {
            KEY_INSTALLATION_ITEM_AUTO_TWEAKS: "auto_tweaks",
            KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING: "install_docker_if_missing",
            KEY_INSTALLATION_ITEM_USE_HOMEBREW: "use_homebrew",
            KEY_INSTALLATION_ITEM_CONFIGURE_DOCKER_RESOURCES: "configure_docker_resources",
            KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD: "docker_install_method",
        }

    def _get_installation_defaults(self) -> Dict[str, tuple]:
        """Get installation defaults with descriptions.

        Returns:
            Dictionary mapping installation keys to (default_value, description) tuples
        """
        default_context = InstallContext()

        return {
            KEY_INSTALLATION_ITEM_AUTO_TWEAKS: (
                default_context.auto_tweaks,
                "Apply system tweaks automatically",
            ),
            KEY_INSTALLATION_ITEM_INSTALL_DOCKER_IF_MISSING: (
                default_context.install_docker_if_missing,
                "Install Docker if not present",
            ),
            KEY_INSTALLATION_ITEM_USE_HOMEBREW: (
                default_context.use_homebrew,
                "Use Homebrew package manager (macOS)",
            ),
            KEY_INSTALLATION_ITEM_CONFIGURE_DOCKER_RESOURCES: (
                default_context.configure_docker_resources,
                "Configure Docker CPU/RAM settings",
            ),
            KEY_INSTALLATION_ITEM_DOCKER_INSTALL_METHOD: (
                default_context.docker_install_method.value,
                "How to install Docker on Linux if it's missing: repository, "
                "repository_then_convenience_script, convenience_script, or skip",
            ),
        }

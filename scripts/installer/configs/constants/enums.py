#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.


from enum import Enum, auto


# Used primarily for getting status from discrete steps during the installer and subsequently logging
class InstallerResult(Enum):
    """Return status for an installation step."""

    SUCCESS = auto()
    FAILURE = auto()
    SKIPPED = auto()


# the user's answer on the final configuration summary
class SummaryChoice(Enum):
    PROCEED = "proceed"  # save (and install)
    BACK = "back"  # return to the configuration settings, keeping every change
    CANCEL = "cancel"  # discard the changes and stop

    @classmethod
    def from_result(cls, result) -> "SummaryChoice":
        """A SummaryChoice from a UI's answer (a SummaryChoice, or True/False from older code)."""
        if isinstance(result, cls):
            return result
        return cls.PROCEED if result else cls.CANCEL


# label for the summary's "go back" choice, the same in every UI
BACK_TO_SETTINGS_LABEL = "Back to Settings"


# top-level control flow for the installer
class ControlFlow(Enum):
    """High-level control over what the installer should do.

    - DRYRUN: log intended actions; make no changes (no file writes, no installs)
    - INSTALL: write configuration and perform installation steps
    - CONFIG: write configuration and ancillary files only; no installation steps
    """

    DRYRUN = auto()
    INSTALL = auto()
    CONFIG = auto()

    # query helpers
    def is_dry_run(self) -> bool:
        return self is ControlFlow.DRYRUN

    def is_config_only(self) -> bool:
        return self is ControlFlow.CONFIG

    def should_write_files(self) -> bool:
        """returns True only when file writes are allowed"""
        return self is not ControlFlow.DRYRUN

    def should_run_install_steps(self) -> bool:
        """returns True only when installation (system-changing) steps should run"""
        return self is ControlFlow.INSTALL

    # logging helpers
    def log_prefix(self) -> str:
        """prefix to use for 'would do' messages in dry-run"""
        return "Dry run: " if self is ControlFlow.DRYRUN else ""

    def would(self, action: str) -> str:
        """formats an action string appropriately for the current mode"""
        return ("Dry run: would " + action) if self is ControlFlow.DRYRUN else action


#####################################################
# ConfigItem Enums
#####################################################


# Docker restart policy constants
class DockerRestartPolicy(Enum):
    UNLESS_STOPPED = "unless-stopped"
    ALWAYS = "always"
    NO = "no"
    ON_FAILURE = "on-failure"


# Filebeat log format constants
class FilebeatLogFormat(Enum):
    JSON = "json"
    RAW = "raw"


# Filebeat field name constants
class FilebeatFieldNames(Enum):
    MESSAGE = "message"
    MISCBEAT = "miscbeat"


# OpenSearch/Elasticsearch mode constants
class SearchEngineMode(Enum):
    OPENSEARCH_LOCAL = "opensearch-local"
    OPENSEARCH_REMOTE = "opensearch-remote"
    ELASTICSEARCH_REMOTE = "elasticsearch-remote"


# NetBox mode constants
class NetboxMode(Enum):
    DISABLED = "disabled"
    LOCAL = "local"
    REMOTE = "remote"


# Authentication method (NGINX_AUTH_MODE)
class NginxAuthMode(Enum):
    BASIC = "basic"
    LDAP = "ldap"
    KEYCLOAK = "keycloak"
    KEYCLOAK_REMOTE = "keycloak_remote"
    NO_AUTHENTICATION = "no_authentication"


# Open ports selection constants
class OpenPortsChoices(Enum):
    NO = "no"
    YES = "yes"
    CUSTOMIZE = "customize"


# Docker installation method constants (Linux): how to install Docker when it isn't installed
class DockerInstallMethod(Enum):
    REPOSITORY = "repository"  # Docker's package repository
    REPOSITORY_THEN_CONVENIENCE_SCRIPT = "repository_then_convenience_script"  # ...and the script if that fails
    CONVENIENCE_SCRIPT = "convenience_script"  # Docker's convenience script (get.docker.com)
    SKIP = "skip"  # don't install Docker


DOCKER_INSTALL_METHOD_LABELS = {
    DockerInstallMethod.REPOSITORY: "Docker's package repository",
    DockerInstallMethod.REPOSITORY_THEN_CONVENIENCE_SCRIPT: "Docker's package repository, then the convenience script if that fails",
    DockerInstallMethod.CONVENIENCE_SCRIPT: "Docker's convenience script",
    DockerInstallMethod.SKIP: "Don't install Docker",
}


def docker_install_method_from_legacy(install_if_missing, try_repository, try_convenience_script):
    """The DockerInstallMethod equivalent to the settings it replaced (installDockerIfMissing,
    tryDockerRepository, tryDockerConvenienceScript), for settings files saved before. None for a
    setting means it wasn't given (defaults: install, repository yes, convenience script no)."""

    def as_bool(value, default):
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("true", "yes", "y", "1", "on")

    if not as_bool(install_if_missing, True):
        return DockerInstallMethod.SKIP
    repository = as_bool(try_repository, True)
    script = as_bool(try_convenience_script, False)
    if repository and script:
        return DockerInstallMethod.REPOSITORY_THEN_CONVENIENCE_SCRIPT
    if repository:
        return DockerInstallMethod.REPOSITORY
    if script:
        return DockerInstallMethod.CONVENIENCE_SCRIPT
    return DockerInstallMethod.SKIP


# Docker Compose installation method constants (Linux): what to do if Compose is still missing
#   after Docker is installed (installing Docker normally includes the Compose plugin)
class DockerComposeInstallMethod(Enum):
    GITHUB = "github"  # download it from Docker's GitHub releases
    SKIP = "skip"  # don't install it


DOCKER_COMPOSE_INSTALL_METHOD_LABELS = {
    DockerComposeInstallMethod.GITHUB: "Download it from Docker Compose's GitHub releases",
    DockerComposeInstallMethod.SKIP: "Don't install it",
}


# Image/Runtime handling constants
class ImageHandlingMethod(Enum):
    LOAD = "load"
    PULL = "pull"
    SKIP = "skip"


# Container runtime constants
class ContainerRuntime(Enum):
    DOCKER = "docker"
    PODMAN = "podman"


# File extraction mode constants
class FileExtractionMode(Enum):
    NONE = "none"
    KNOWN = "known"
    MAPPED = "mapped"
    ALL = "all"
    INTERESTING = "interesting"
    NOTCOMMTXT = "notcommtxt"


# File preservation mode constants
class FilePreservationMode(Enum):
    QUARANTINED = "quarantined"
    ALL = "all"
    NONE = "none"


# Arkime compression types
class ArkimePCAPCompression(Enum):
    NONE = "none"
    GZIP = "gzip"
    ZSTD = "zstd"

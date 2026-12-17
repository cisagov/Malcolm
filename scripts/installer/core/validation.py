#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""
Validation helpers for Malcolm configuration.

This module provides minimal dependency-aware validation to ensure users
complete fields that were effectively required in the legacy installer.

Goals:
- Keep rules centralized (single source of truth)
- Be presentation-agnostic (usable by TUI/DUI/GUI/Silent)
- Respect dependency visibility (only enforce when inputs are relevant)
"""

from dataclasses import dataclass
from typing import List, Set

from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM
from scripts.installer.configs.constants.constants import (
    LOCAL_LOGSTASH_HOST,
    LOCAL_DASHBOARDS_URL,
    LOCAL_OPENSEARCH_URL,
    LOCAL_ARKIME_WISE_URL,
)
from scripts.installer.configs.constants.configuration_item_keys import (
    KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD,
    KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
    KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    KEY_CONFIG_ITEM_AUTH_MODE,
    KEY_CONFIG_ITEM_ARKIME_WISE_URL,
    KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC,
    KEY_CONFIG_ITEM_CLEAN_UP_OLD_INDICES,
    KEY_CONFIG_ITEM_DASHBOARDS_URL,
    KEY_CONFIG_ITEM_EXPOSE_OPENSEARCH,
    KEY_CONFIG_ITEM_INDEX_PRUNE_THRESHOLD,
    KEY_CONFIG_ITEM_LIVE_ARKIME,
    KEY_CONFIG_ITEM_LIVE_SURICATA,
    KEY_CONFIG_ITEM_LIVE_ZEEK,
    KEY_CONFIG_ITEM_LOGSTASH_HOST,
    KEY_CONFIG_ITEM_MALCOLM_PROFILE,
    KEY_CONFIG_ITEM_NETBOX_MODE,
    KEY_CONFIG_ITEM_NETBOX_URL,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE,
    KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_URL,
    KEY_CONFIG_ITEM_PCAP_IFACE,
    KEY_CONFIG_ITEM_PCAP_NETSNIFF,
    KEY_CONFIG_ITEM_PCAP_TCPDUMP,
    KEY_CONFIG_ITEM_TRAEFIK_ENTRYPOINT,
    KEY_CONFIG_ITEM_TRAEFIK_HOST,
    KEY_CONFIG_ITEM_TRAEFIK_LABELS,
    KEY_CONFIG_ITEM_TRAEFIK_OPENSEARCH_HOST,
    KEY_CONFIG_ITEM_TRAEFIK_RESOLVER,
)
from scripts.installer.configs.constants.enums import (
    SearchEngineMode,
    NetboxMode,
    NginxAuthMode,
)


@dataclass
class ValidationIssue:
    key: str
    label: str
    message: str


def _is_non_empty_str(value) -> bool:
    return isinstance(value, str) and len(value.strip()) > 0


def _validate_local_vs_remote_urls(malcolm_config, add_issue) -> None:
    profile = malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
    primary_mode = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE)
    arkime_live = malcolm_config.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME)

    if isinstance(profile, str) and isinstance(primary_mode, str):
        lshost = malcolm_config.get_value(KEY_CONFIG_ITEM_LOGSTASH_HOST)
        osurl = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL)
        dashurl = malcolm_config.get_value(KEY_CONFIG_ITEM_DASHBOARDS_URL)
        wiseurl = malcolm_config.get_value(KEY_CONFIG_ITEM_ARKIME_WISE_URL)

        def _validate_conn_for_profile(
            conn_value: str,
            local_conn: str,
            key_name: str,
            label: str,
            profile: str,
            blank_ok: bool = False,
            valid_example: str = '',
        ):
            if _is_non_empty_str(conn_value):
                if profile == PROFILE_HEDGEHOG:
                    if conn_value == local_conn:
                        add_issue(
                            key_name,
                            f"{profile} run profile requires remote {label} connection ({valid_example})",
                        )
                elif conn_value != local_conn:
                    add_issue(
                        key_name,
                        f"{profile} run profile requires {local_conn} for its local {label} connection",
                    )
            elif not blank_ok:
                add_issue(
                    conn_value,
                    f"{label} connection cannot be blank ({local_conn if profile == PROFILE_MALCOLM else valid_example})",
                )

        def _validate_url_for_mode(
            url_value: str,
            local_url: str,
            local_modes: Set[str],
            key_name: str,
            label: str,
            mode: str,
            valid_example: str = 'https://host:port',
            blank_ok: bool = False,
        ):
            if _is_non_empty_str(url_value):
                if mode not in local_modes:
                    if url_value == local_url:
                        add_issue(
                            key_name,
                            f"Primary data store {mode} requires remote {label} URL",
                        )
                elif url_value != local_url:
                    add_issue(
                        key_name,
                        f"Primary data store {mode} requires {local_url} for its {label} URL",
                    )
            elif not blank_ok:
                add_issue(
                    key_name,
                    f"{label} URL cannot be blank ({local_url if mode == SearchEngineMode.OPENSEARCH_LOCAL.value else valid_example})",
                )

        _validate_conn_for_profile(
            lshost,
            LOCAL_LOGSTASH_HOST,
            KEY_CONFIG_ITEM_LOGSTASH_HOST,
            "Logstash",
            profile,
            profile == PROFILE_HEDGEHOG,
            "host:port",
        )

        _validate_conn_for_profile(
            wiseurl,
            LOCAL_ARKIME_WISE_URL,
            KEY_CONFIG_ITEM_ARKIME_WISE_URL,
            "Arkime WISE",
            profile if (not arkime_live) else PROFILE_HEDGEHOG,
            arkime_live or (profile == PROFILE_HEDGEHOG),
            "https://host/wise/",
        )

        _validate_url_for_mode(
            osurl,
            LOCAL_OPENSEARCH_URL,
            {SearchEngineMode.OPENSEARCH_LOCAL.value},
            KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL,
            "OpenSearch",
            primary_mode,
            # a sensor that forwards nothing reaches no OpenSearch, and provisioning clears the URL
            blank_ok=not malcolm_config.is_item_visible(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_URL),
        )

        if profile == PROFILE_MALCOLM:
            _validate_url_for_mode(
                dashurl,
                LOCAL_DASHBOARDS_URL,
                {SearchEngineMode.OPENSEARCH_LOCAL.value, SearchEngineMode.OPENSEARCH_REMOTE.value},
                KEY_CONFIG_ITEM_DASHBOARDS_URL,
                "Dashboards",
                primary_mode,
            )


def _validate_secondary_remote(malcolm_config, add_issue) -> None:
    # the secondary store's type is blank until one is chosen, and without one nothing is written
    #   (OPENSEARCH_SECONDARY is empty), so the store would quietly be off again after a reload
    if malcolm_config.is_item_visible(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE):
        if not _is_non_empty_str(malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE)):
            add_issue(
                KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_MODE,
                "Required when forwarding logs to a remote secondary store",
            )
    if malcolm_config.is_item_visible(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_URL):
        sval = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_URL)
        if not _is_non_empty_str(sval):
            add_issue(
                KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_URL,
                "Required when forwarding logs to a remote secondary store",
            )


def _validate_traefik_labels(malcolm_config, add_issue) -> None:
    try:
        tlabels = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_TRAEFIK_LABELS))
    except Exception:
        tlabels = False

    if not tlabels:
        return

    for key, reason in (
        (KEY_CONFIG_ITEM_TRAEFIK_HOST, "Required when Traefik labels are enabled"),
        (
            KEY_CONFIG_ITEM_TRAEFIK_ENTRYPOINT,
            "Required when Traefik labels are enabled",
        ),
        (
            KEY_CONFIG_ITEM_TRAEFIK_RESOLVER,
            "Required when Traefik labels are enabled",
        ),
    ):
        try:
            if malcolm_config.is_item_visible(key):
                v = malcolm_config.get_value(key)
                if not _is_non_empty_str(v):
                    add_issue(key, reason)
        except Exception:
            pass

    try:
        primary_mode = malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE)
        os_exposed = malcolm_config.get_value(KEY_CONFIG_ITEM_EXPOSE_OPENSEARCH)
        if isinstance(primary_mode, str) and primary_mode == SearchEngineMode.OPENSEARCH_LOCAL.value and os_exposed:
            oshost = malcolm_config.get_value(KEY_CONFIG_ITEM_TRAEFIK_OPENSEARCH_HOST)
            host = malcolm_config.get_value(KEY_CONFIG_ITEM_TRAEFIK_HOST)
            if not _is_non_empty_str(oshost) or (host and oshost == host):
                add_issue(
                    KEY_CONFIG_ITEM_TRAEFIK_OPENSEARCH_HOST,
                    "Required (and must differ from Malcolm host) when Traefik labels are enabled with local OpenSearch",
                )
    except Exception:
        pass


def _validate_live_capture_iface(malcolm_config, add_issue) -> None:
    capture_enabled = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC))
    if not capture_enabled:
        return
    any_method = any(
        bool(malcolm_config.get_value(k))
        for k in (
            KEY_CONFIG_ITEM_LIVE_ARKIME,
            KEY_CONFIG_ITEM_PCAP_NETSNIFF,
            KEY_CONFIG_ITEM_PCAP_TCPDUMP,
            KEY_CONFIG_ITEM_LIVE_ZEEK,
            KEY_CONFIG_ITEM_LIVE_SURICATA,
        )
    )
    if any_method:
        if malcolm_config.is_item_visible(KEY_CONFIG_ITEM_PCAP_IFACE):
            pcap_iface = malcolm_config.get_value(KEY_CONFIG_ITEM_PCAP_IFACE)
            if not (
                (isinstance(pcap_iface, str) and _is_non_empty_str(pcap_iface))
                or (isinstance(pcap_iface, list) and pcap_iface and all(_is_non_empty_str(x) for x in pcap_iface))
            ):
                add_issue(
                    KEY_CONFIG_ITEM_PCAP_IFACE,
                    "Required when live capture is enabled",
                )


def _validate_netbox_remote(malcolm_config, add_issue) -> None:
    netbox_mode = malcolm_config.get_value(KEY_CONFIG_ITEM_NETBOX_MODE)
    if isinstance(netbox_mode, str) and netbox_mode == NetboxMode.REMOTE.value:
        if malcolm_config.is_item_visible(KEY_CONFIG_ITEM_NETBOX_URL):
            nval = malcolm_config.get_value(KEY_CONFIG_ITEM_NETBOX_URL)
            if not _is_non_empty_str(nval):
                add_issue(
                    KEY_CONFIG_ITEM_NETBOX_URL,
                    "Required when NetBox mode is remote",
                )


def _validate_live_pcap_capture(malcolm_config, add_issue) -> None:
    netsniff = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_PCAP_NETSNIFF))
    tcpdump = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_PCAP_TCPDUMP))
    arkime = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_LIVE_ARKIME))
    if sum([netsniff, tcpdump, arkime]) > 1:
        add_issue(
            KEY_CONFIG_ITEM_CAPTURE_LIVE_NETWORK_TRAFFIC,
            "Only one PCAP generator (tcpdump, netsniff-ng, or Arkime) can be enabled for live capture",
        )

    if (
        arkime
        and (profile := malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE))
        and (primary_mode := malcolm_config.get_value(KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_MODE))
        and isinstance(profile, str)
        and isinstance(primary_mode, str)
        and primary_mode == SearchEngineMode.OPENSEARCH_LOCAL.value
        and profile == PROFILE_MALCOLM
    ):
        add_issue(
            KEY_CONFIG_ITEM_LIVE_ARKIME,
            f"Arkime live capture is not available for the {profile} run profile with {primary_mode} as the primary data store",
        )


def _validate_old_artifact_cleanup(malcolm_config, add_issue) -> None:
    if (profile := malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)) and (profile == PROFILE_MALCOLM):
        delete_old_indexes = bool(malcolm_config.get_value(KEY_CONFIG_ITEM_CLEAN_UP_OLD_INDICES))
        index_prune_threshold = malcolm_config.get_value(KEY_CONFIG_ITEM_INDEX_PRUNE_THRESHOLD) or ""
        if delete_old_indexes and ((not index_prune_threshold) or (str(index_prune_threshold) == "0")):
            add_issue(
                KEY_CONFIG_ITEM_INDEX_PRUNE_THRESHOLD,
                '"Delete Old Indices" is enabled without specifying a prune threshold',
            )


def validate_required(malcolm_config, include_admin_account: bool = True) -> List[ValidationIssue]:
    """Validate dependency-driven required fields.

    Only enforces when fields are relevant/visible according to the current
    dependency state, mirroring legacy prompts that would not proceed without
    these values.

    include_admin_account=False leaves out the administrator account check: a non-interactive run
    without one warns instead (see admin_account_issues) and start() asks for it.

    Returns:
        A list of ValidationIssue objects. Empty if all checks pass.
    """
    issues: List[ValidationIssue] = []

    def add_issue(key: str, reason: str):
        item = malcolm_config.get_item(key)
        label = item.label if item else key
        issues.append(ValidationIssue(key=key, label=label, message=reason))

    # 1) OpenSearch/Elasticsearch primary local vs.  remote mode requires valid URLs,
    #    Hedgehog profile -> require Logstash host:port
    try:
        _validate_local_vs_remote_urls(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_local_vs_remote_urls): {e}")

    # 2) Secondary document store -> require its type, then a remote one's URL (enforced by visibility)
    try:
        _validate_secondary_remote(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_secondary_remote): {e}")

    # 3) Traefik labels enabled -> require host/entrypoint/resolver
    try:
        _validate_traefik_labels(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_traefik_labels): {e}")

    # 4) Live capture with any capture method -> require interface
    try:
        _validate_live_capture_iface(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_live_capture_iface): {e}")

    # 5) NetBox remote -> require URL
    try:
        _validate_netbox_remote(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_netbox_remote): {e}")

    # 6) Only one live PCAP capture method allowed, arkime can't be used with malcolm profile and opensearch-local
    try:
        _validate_live_pcap_capture(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_live_pcap_capture): {e}")

    # 7) old artifact cleanup
    try:
        _validate_old_artifact_cleanup(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_old_artifact_cleanup): {e}")

    # 8) Keycloak authentication -> require realm, redirect URI and URL
    try:
        _validate_keycloak(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_keycloak): {e}")

    # 9) the local administrator account
    if include_admin_account:
        try:
            issues.extend(admin_account_issues(malcolm_config))
        except Exception as e:
            InstallerLogger.error(f"Error validating configuration (admin_account_issues): {e}")

    # 10) remote OpenSearch/Elasticsearch accounts need both a username and a password
    try:
        _validate_opensearch_accounts(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_opensearch_accounts): {e}")

    # 11) an email alert sender account needs all of its parts
    try:
        _validate_email_sender(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_email_sender): {e}")

    # 12) values from a loaded configuration that couldn't be used
    try:
        _validate_load_issues(malcolm_config, add_issue)
    except Exception as e:
        InstallerLogger.error(f"Error validating configuration (_validate_load_issues): {e}")

    # configuring authentication alone (install.py --auth), only its settings can be changed, so
    #   only its issues are reported
    if getattr(malcolm_config, "auth_only", False):
        from scripts.installer.utils.settings_scope import SettingsScope, item_in_scope

        issues = [issue for issue in issues if item_in_scope(issue.key, SettingsScope.AUTH)]

    return issues


def _validate_keycloak(malcolm_config, add_issue) -> None:
    """Keycloak authentication (embedded or remote) can't work without its realm, redirect URI and URL."""
    profile = malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
    mode = malcolm_config.get_value(KEY_CONFIG_ITEM_AUTH_MODE)
    keycloak_modes = (NginxAuthMode.KEYCLOAK.value, NginxAuthMode.KEYCLOAK_REMOTE.value)
    if (profile != PROFILE_MALCOLM) or (mode not in keycloak_modes):
        return
    for key in (
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REALM,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_REDIRECT_URI,
        KEY_CONFIG_ITEM_AUTH_KEYCLOAK_URL,
    ):
        if not _is_non_empty_str(malcolm_config.get_value(key)):
            add_issue(key, f"required for {mode} authentication")


def admin_account_issues(malcolm_config) -> List[ValidationIssue]:
    """The local administrator account needs a username and a password (one typed now, or one
    already stored) whenever the authentication method uses it."""
    issues: List[ValidationIssue] = []
    if not malcolm_config.is_item_visible(KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME):
        return issues

    def add(key, message):
        item = malcolm_config.get_item(key)
        issues.append(ValidationIssue(key=key, label=item.label if item else key, message=message))

    if not _is_non_empty_str(malcolm_config.get_value(KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME)):
        add(KEY_CONFIG_ITEM_AUTH_ADMIN_USERNAME, "required: Malcolm needs a local administrator account")
    if not (
        _is_non_empty_str(malcolm_config.get_value(KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD))
        or malcolm_config.is_secret_stored(KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD)
    ):
        add(KEY_CONFIG_ITEM_AUTH_ADMIN_PASSWORD, "required: no administrator password is set yet")
    return issues


def _validate_email_sender(malcolm_config, add_issue) -> None:
    from scripts.installer.configs.constants.configuration_item_keys import (
        KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD,
        KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER,
        KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME,
    )

    keys = (KEY_CONFIG_ITEM_AUTH_EMAIL_SENDER, KEY_CONFIG_ITEM_AUTH_EMAIL_USERNAME, KEY_CONFIG_ITEM_AUTH_EMAIL_PASSWORD)
    if not malcolm_config.is_item_visible(keys[0]):
        return
    filled = [_is_non_empty_str(malcolm_config.get_value(key)) for key in keys]
    if any(filled) and not all(filled):
        for key, is_filled in zip(keys, filled):
            if not is_filled:
                add_issue(key, "required to store an email alert sender account (or leave all three blank)")


def _validate_opensearch_accounts(malcolm_config, add_issue) -> None:
    for username_key, password_key in (
        (KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_USERNAME, KEY_CONFIG_ITEM_OPENSEARCH_PRIMARY_PASSWORD),
        (KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_USERNAME, KEY_CONFIG_ITEM_OPENSEARCH_SECONDARY_PASSWORD),
    ):
        if not malcolm_config.is_item_visible(username_key):
            continue
        has_username = _is_non_empty_str(malcolm_config.get_value(username_key))
        has_password = _is_non_empty_str(malcolm_config.get_value(password_key))
        if has_username and not has_password:
            add_issue(password_key, "required along with the username")
        elif has_password and not has_username:
            add_issue(username_key, "required along with the password")


def _validate_load_issues(malcolm_config, add_issue) -> None:
    """Report values from a loaded source (settings file, .env files, etc.) that were invalid.

    The installer kept another value for these instead, so the user should look at them before
    saving. Setting the value clears the issue. Settings that are hidden for the current
    configuration aren't used by it and can't be reached in the menus, so those are only logged.
    """
    for key, issue in malcolm_config.get_load_issues().items():
        if malcolm_config.is_item_visible(key):
            add_issue(key, f"the loaded value couldn't be used ({issue.message}); set it to continue")
        else:
            InstallerLogger.warning(f"Ignoring unusable loaded value for hidden setting {key}: {issue.message}")


def format_validation_summary(issues: List[ValidationIssue]) -> str:
    """Create a human-readable summary of validation issues."""
    if not issues:
        return ""
    lines = [
        "Some settings are missing or invalid:",
    ]
    for issue in issues:
        lines.append(f"- {issue.label}: {issue.message}")
    return "\n".join(lines)

#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

import re
from typing import Any, Optional

from scripts.malcolm_constants import (
    LOGSTASH_JAVA_OPTS_DEFAULT,
    OPENSEARCH_JAVA_OPTS_DEFAULT,
)
from scripts.malcolm_utils import (
    true_or_false_no_quotes,
    remove_suffix,
    DATABASE_MODE_LABELS,
    DATABASE_MODE_ENUMS,
)
from scripts.malcolm_common import FormatNetBoxSubnetFilter
from scripts.installer.configs.constants.constants import SERVICE_PORT_LOGSTASH, LOCAL_LOGSTASH_HOST
from scripts.installer.configs.constants.enums import SearchEngineMode


def _env_str_to_bool(value: Optional[str]) -> bool:
    """Return True iff value is the string 'true' (case-insensitive).

    Treat None and empty values as False for robustness.
    """
    if value is None:
        return False
    return str(value).strip().lower() == "true"


def _db_mode_to_label(mode: Any) -> str:
    """Normalize database mode to its textual label for env values."""
    if isinstance(mode, int):
        return DATABASE_MODE_LABELS.get(mode, "")
    if mode in DATABASE_MODE_ENUMS:
        return mode
    return str(mode)


def _db_label_from_env(value: str) -> str:
    """Normalize env value for DB mode to the expected textual label."""
    if value in DATABASE_MODE_ENUMS:
        return value
    v = str(value).strip()
    if v.isdigit():
        return DATABASE_MODE_LABELS.get(int(v), value)
    return value


def _rotated_pcap_forward(auto_flag: bool, live_flag: bool) -> str:
    """Forward transform shared by {arkime,suricata,zeek}-rotated-pcap env vars."""
    return true_or_false_no_quotes(auto_flag and (not live_flag))


def _rotated_pcap_reverse(value: str):
    """Reverse transform shared by {arkime,suricata,zeek}-rotated-pcap env vars.

    Returns ("", live_flag). The empty first element tells the loader to skip
    the auto_flag so we don't clobber the user's configured value.
    """
    return ("", not _env_str_to_bool(value))


custom_transform_arkime_rotated_pcap = _rotated_pcap_forward
custom_reverse_transform_arkime_rotated_pcap = _rotated_pcap_reverse


def custom_transform_suricata_disable_ics_all(malcolmIcs: bool) -> str:
    return true_or_false_no_quotes(not malcolmIcs)


def custom_reverse_transform_suricata_disable_ics_all(value: str) -> bool:
    return not _env_str_to_bool(value)


custom_transform_suricata_rotated_pcap = _rotated_pcap_forward
custom_reverse_transform_suricata_rotated_pcap = _rotated_pcap_reverse


def custom_transform_pipeline_enabled(value: bool) -> str:
    return true_or_false_no_quotes(not value)


def custom_reverse_transform_pipeline_enabled(value: str) -> bool:
    return not _env_str_to_bool(value)


def custom_transform_filebeat_syslog_tcp_listen(tcp_port: int) -> str:
    return true_or_false_no_quotes(tcp_port is not None and tcp_port > 0)


def custom_reverse_transform_filebeat_syslog_tcp_listen(value: str) -> None:
    # This is a derived env var that should not set config values during loading
    # to avoid conflicts with the port env var. Return None to skip setting.
    return None


def custom_transform_zeek_disable_stats(captureStats: bool) -> str:
    return true_or_false_no_quotes(not captureStats)


def custom_reverse_transform_zeek_disable_stats(value: str) -> bool:
    # The env var represents *disabling* stats. CaptureStats should be the inverse.
    return not _env_str_to_bool(value)


custom_transform_zeek_rotated_pcap = _rotated_pcap_forward
custom_reverse_transform_zeek_rotated_pcap = _rotated_pcap_reverse


def custom_transform_filebeat_syslog_udp_listen(udp_port: int) -> str:
    return true_or_false_no_quotes(udp_port is not None and udp_port > 0)


def custom_reverse_transform_filebeat_syslog_udp_listen(value: str) -> None:
    # This is a derived env var that should not set config values during loading
    # to avoid conflicts with the port env var. Return None to skip setting.
    return None


def custom_reverse_transform_opensearch_index_prune_threshold(value: str):
    """Reverse transform for OPENSEARCH_INDEX_PRUNE_THRESHOLD.

    Returns tuple (threshold, clean up old indices). Accepts the raw string (e.g., '250G', '60%');
    '0' or empty is unset, so the threshold can remain at its default. "Clean up old indices" has no
    variable of its own, and the threshold is what turns index pruning on, so it follows: on for a
    threshold that's set, off for '0' or empty. (Left unset, it would follow the other cleanup
    settings back on after a reload, and Save would then ask for a threshold nobody wanted.)
    """
    v = "" if value is None else str(value).strip()
    if v in ("", "0"):
        return ("", False)
    return (v, True)


def custom_transform_opensearch_index_prune_threshold(threshold_str: str, _clean_up_old_indices: bool = None) -> str:
    """Forward transform for OPENSEARCH_INDEX_PRUNE_THRESHOLD.

    Consumers expect '0' to disable pruning. When the config item is empty,
    write '0' instead of an empty string. Otherwise, pass through verbatim.
    (Turning index cleanup off already clears the threshold, by a dependency rule.)
    """
    if threshold_str is None or str(threshold_str).strip() == "":
        return "0"
    return str(threshold_str)


def custom_transform_logstash_java_opts(lsMemory: str) -> str:
    return re.sub(r"(-Xm[sx])(\w+)", rf"\g<1>{lsMemory}", LOGSTASH_JAVA_OPTS_DEFAULT)


def custom_reverse_transform_logstash_java_opts(value: str) -> str:
    match = re.search(r"-Xm[sx](\d+)([gGmMkK]?)", value)
    if not match:
        return ""
    size, unit = match.groups()
    # Always return what the file says, even when it matches this host's suggested size: skipping it
    #   would let another default replace a value the user saved.
    return f"{size}{unit or 'g'}"


def custom_transform_opensearch_primary(opensearchPrimaryMode) -> str:
    return _db_mode_to_label(opensearchPrimaryMode)


def custom_reverse_transform_opensearch_primary(value: str):
    """Return the string label expected by the config item given an index."""
    return _db_label_from_env(value)


def custom_transform_opensearch_secondary(opensearchSecondaryMode) -> str:
    return _db_mode_to_label(opensearchSecondaryMode)


def custom_reverse_transform_opensearch_secondary(value: str):
    # Same logic as primary
    return _db_label_from_env(value)


def custom_transform_opensearch_java_opts(osMemory: str) -> str:
    return re.sub(r"(-Xm[sx])(\w+)", rf"\g<1>{osMemory}", OPENSEARCH_JAVA_OPTS_DEFAULT)


def custom_reverse_transform_opensearch_java_opts(value: str) -> str:
    match = re.search(r"-Xm[sx](\d+)([gGmMkK]?)", value)
    if not match:
        return ""
    size, unit = match.groups()
    # Always return what the file says, even when it matches this host's suggested size: skipping it
    #   would let another default replace a value the user saved.
    return f"{size}{unit or 'g'}"


def custom_transform_pcap_enable_tcpdump(pcapTcpDump: bool, pcapNetSniff: bool, captureLive: bool) -> str:
    """Forward transform for PCAP_ENABLE_TCPDUMP.

    Maps 3 config items but only uses the first two for the transform logic.
    """
    return true_or_false_no_quotes(pcapTcpDump and (not pcapNetSniff))


def custom_reverse_transform_pcap_enable_tcpdump(value: str):
    """Reverse transform for PCAP_ENABLE_TCPDUMP.

    Returns tuple (tcpdump, netsniff, captureLive).
    Only tcpdump is authoritative; netsniff and captureLive are derived/ignored.
    """
    tcpdump_enabled = _env_str_to_bool(value)
    return (tcpdump_enabled, "", "")


def custom_transform_container_runtime_key(runtime_bin: str) -> str:
    """CONTAINER_RUNTIME_KEY is the runtime binary (e.g., 'docker', 'podman')."""
    return runtime_bin


def custom_reverse_transform_container_runtime_key(value: str) -> str:
    """Return the runtime binary from CONTAINER_RUNTIME_KEY.

    Files written for Malcolm's old Kubernetes deployment method hold 'kubernetes' here, which
    isn't a runtime the installer can select. An empty string tells the loader to skip it, so the
    runtime keeps its default.
    """
    value = (value or "").strip()
    return "" if value == "kubernetes" else value


def _enabled_to_disable_flag_forward(feature_enabled: bool) -> str:
    """Forward transform for ZEEK_DISABLE_* env vars.

    Write empty when the feature is enabled (absence means not-disabled); write
    "true" when disabled.
    """
    return "" if feature_enabled else true_or_false_no_quotes(True)


def _disable_flag_to_enabled_reverse(value: str) -> bool:
    """Reverse transform for ZEEK_DISABLE_* env vars.

    Empty env value means the feature is enabled; otherwise enabled == not(true).
    """
    return True if value == "" else not (value.lower() == "true")


custom_transform_zeek_disable_ics_all = _enabled_to_disable_flag_forward
custom_reverse_transform_zeek_disable_ics_all = _disable_flag_to_enabled_reverse

custom_transform_zeek_disable_intel_live = _enabled_to_disable_flag_forward
custom_reverse_transform_zeek_disable_intel_live = _disable_flag_to_enabled_reverse

custom_transform_zeek_disable_intel_offline = _enabled_to_disable_flag_forward
custom_reverse_transform_zeek_disable_intel_offline = _disable_flag_to_enabled_reverse

custom_transform_zeek_disable_best_guess_ics = _enabled_to_disable_flag_forward
custom_reverse_transform_zeek_disable_best_guess_ics = _disable_flag_to_enabled_reverse


def custom_transform_netbox_auto_populate_subnet_filter(value: str) -> str:
    return FormatNetBoxSubnetFilter(value)


def custom_reverse_transform_netbox_auto_populate_subnet_filter(value: str) -> str:
    return value


def custom_transform_netbox_url(netboxMode: str, netboxUrl: str) -> str:
    return netboxUrl if (netboxMode == "remote") else ""


def custom_reverse_transform_netbox_url(value: str):
    if value:
        return ("remote", value)
    # Empty URL ⇒ keep existing mode (skip) and do not set netboxUrl
    return ("", "")


def custom_transform_malcolm_username(adminUsername: str):
    """MALCOLM_USERNAME is written along with the password hash and htpasswd by the auth
    provisioning step (a new username has to move the htpasswd line), never by itself."""
    return None


def custom_reverse_transform_malcolm_username(value: str) -> str:
    return "" if value is None else str(value)


def custom_transform_nginx_auth_mode(authMode: str) -> str:
    return str(authMode or "basic")


def custom_reverse_transform_nginx_auth_mode(value: str):
    """Reverse transform for NGINX_AUTH_MODE.

    The setting used to be NGINX_BASIC_AUTH, and control.py copies an old value over unchanged:
    "true" meant basic authentication and "false" meant LDAP.
    """
    legacy = {"true": "basic", "false": "ldap"}
    normalized = str(value or "").strip().lower()
    return legacy.get(normalized, normalized)


def custom_transform_logstash_host(logstashHost: str, remoteMalcolmHost: str) -> str:
    """
    remoteMalcolmHost is a derived flag.
    """
    return logstashHost


def custom_reverse_transform_logstash_host(value: str):
    """Reverse transform for LOGSTASH_HOST.

    Returns tuple (logstashHost, remoteMalcolmHost).
    """
    return (value, remove_suffix(value, f':{SERVICE_PORT_LOGSTASH}') if value != LOCAL_LOGSTASH_HOST else "")


def custom_transform_opensearch_url(opensearchPrimaryMode: str, opensearchPrimaryUrl: str) -> str:
    """Forward transform for OPENSEARCH_URL.

    When using local OpenSearch (opensearch-local), return the default internal URL
    even if the user didn't provide one (since the field is hidden for local mode).
    For remote modes, return the user-provided URL or empty if None.
    """
    if opensearchPrimaryMode == SearchEngineMode.OPENSEARCH_LOCAL.value:
        # For local mode, use default if URL is None/empty
        if not opensearchPrimaryUrl or str(opensearchPrimaryUrl).strip() == "":
            return "https://opensearch:9200"
        return opensearchPrimaryUrl
    # For remote modes, return the URL or empty string
    return opensearchPrimaryUrl if opensearchPrimaryUrl else ""


def custom_reverse_transform_opensearch_url(value: str):
    """Reverse transform for OPENSEARCH_URL.

    Return tuple (mode, url). If the URL is the default local URL, don't set mode.
    Otherwise preserve the URL value.
    """
    if value == "https://opensearch:9200":
        # Default local URL - don't override mode, don't set URL (it will use default)
        return ("", "")
    # Non-default URL - preserve it but don't infer mode
    return ("", value if value else "")


# Live capture transforms
def custom_transform_arkime_live_capture(liveArkime: bool, captureLive: bool) -> str:
    """Forward transform for ARKIME_LIVE_CAPTURE.

    Write true only if live Arkime is enabled.
    captureLive is a derived/shared flag.
    """
    return true_or_false_no_quotes(liveArkime)


def custom_reverse_transform_arkime_live_capture(value: str):
    """Reverse transform for ARKIME_LIVE_CAPTURE.

    Returns tuple (liveArkime, captureLive).
    """
    live_arkime = _env_str_to_bool(value)
    # Don't set captureLive from this env var (it's set by dependency system)
    return (live_arkime, "")


def custom_transform_zeek_live_capture(liveZeek: bool, captureLive: bool) -> str:
    """Forward transform for ZEEK_LIVE_CAPTURE.

    Write true only if live Zeek is enabled.
    captureLive is a derived/shared flag.
    """
    return true_or_false_no_quotes(liveZeek)


def custom_reverse_transform_zeek_live_capture(value: str):
    """Reverse transform for ZEEK_LIVE_CAPTURE.

    Returns tuple (liveZeek, captureLive).
    """
    live_zeek = _env_str_to_bool(value)
    # Don't set captureLive from this env var (it's set by dependency system)
    return (live_zeek, "")


def custom_transform_suricata_live_capture(liveSuricata: bool, captureLive: bool) -> str:
    """Forward transform for SURICATA_LIVE_CAPTURE.

    Write true only if live Suricata is enabled.
    captureLive is a derived/shared flag.
    """
    return true_or_false_no_quotes(liveSuricata)


def custom_reverse_transform_suricata_live_capture(value: str):
    """Reverse transform for SURICATA_LIVE_CAPTURE.

    Returns tuple (liveSuricata, captureLive).
    """
    live_suricata = _env_str_to_bool(value)
    # Don't set captureLive from this env var (it's set by dependency system)
    return (live_suricata, "")


def custom_transform_pcap_enable_netsniff(pcapNetSniff: bool, captureLive: bool) -> str:
    """Forward transform for PCAP_ENABLE_NETSNIFF.

    Write true only if netsniff is enabled.
    captureLive is a derived/shared flag.
    """
    return true_or_false_no_quotes(pcapNetSniff)


def custom_reverse_transform_pcap_enable_netsniff(value: str):
    """Reverse transform for PCAP_ENABLE_NETSNIFF.

    Returns tuple (pcapNetSniff, captureLive).
    """
    netsniff = _env_str_to_bool(value)
    # Don't set captureLive from this env var (it's set by dependency system)
    return (netsniff, "")

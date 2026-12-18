#!/usr/bin/env bash

set -e
set -u
set -o pipefail

ENCODING="utf-8"

[[ "${SURICATA_UPDATE_RULES:-"false"}" == "true" ]] || exit 0

function finish {
  # nothing here at the moment
  true
}

if type suricata-update >/dev/null 2>&1; then
  trap finish EXIT

  if [[ "${SURICATA_UPDATE_DEBUG:-"false"}" == "true" ]]; then
    DEBUG_FLAG="--verbose"
    UPDATE_IGNORE_FLAG=
    UPDATE_IGNORE="."
  else
    DEBUG_FLAG="--quiet"
    UPDATE_IGNORE_FLAG="-v"
    UPDATE_IGNORE='with same revision, keeping the first rule seen'
  fi

  # offline mode rebuilds the ruleset from the cached sources in the data directory
  # without touching the network (used to apply disable.conf etc. when updates are off)
  if [[ "${SURICATA_UPDATE_OFFLINE:-"false"}" == "true" ]]; then
    OFFLINE_FLAG="--offline"
    SURICATA_UPDATE_SOURCES="false"
  else
    OFFLINE_FLAG=
  fi

  [[ "${SURICATA_UPDATE_SOURCES:-"true"}" == "true" ]] && \
    suricata-update update-sources \
      $DEBUG_FLAG \
      --suricata /usr/bin/suricata-offline \
      --data-dir "${SURICATA_MANAGED_DIR:-/var/lib/suricata}" \
      --config "${SURICATA_UPDATE_CONFIG_FILE:-/etc/suricata/update.yaml}" \
      --suricata-conf "${SURICATA_CONFIG_FILE:-/etc/suricata/suricata.yaml}" 2>&1

  # Enable indexed rule sources requested through the environment. Source specs are
  # comma-separated; optional source parameters are separated from the source name
  # with '|', for example: et/pro|secret-code=example.
  #
  # Not in offline mode: suricata-update --offline refuses to run at all if any enabled
  # source has never been downloaded, and only ET Open is cached at build time. Skipping
  # this lets the offline rebuild fall back to the cached ET Open ruleset so disable.conf
  # and the other .conf files are still applied.
  if [[ -n "${SURICATA_UPDATE_ENABLE_SOURCES:-}" ]] && [[ -n "${OFFLINE_FLAG}" ]]; then
    SKIPPED_SOURCES="$(tr ',' '\n' <<< "${SURICATA_UPDATE_ENABLE_SOURCES}" | \
      awk -F'|' '{ gsub(/^[[:space:]]+|[[:space:]]+$/, "", $1); if (length($1) && ($1 != "et/open")) print $1 }' | \
      paste -sd, -)"
    [[ -n "${SKIPPED_SOURCES}" ]] && \
      echo "NOTICE: offline Suricata rule rebuild uses only cached sources; not enabling ${SKIPPED_SOURCES}" >&2
  elif [[ -n "${SURICATA_UPDATE_ENABLE_SOURCES:-}" ]]; then
    IFS=',' read -r -a SOURCE_SPECS <<< "${SURICATA_UPDATE_ENABLE_SOURCES}"
    for SOURCE_SPEC in "${SOURCE_SPECS[@]}"; do
      IFS='|' read -r -a SOURCE_PARTS <<< "${SOURCE_SPEC}"
      SOURCE_NAME="${SOURCE_PARTS[0]}"
      SOURCE_NAME="${SOURCE_NAME#"${SOURCE_NAME%%[![:space:]]*}"}"
      SOURCE_NAME="${SOURCE_NAME%"${SOURCE_NAME##*[![:space:]]}"}"
      [[ -n "${SOURCE_NAME}" ]] || continue

      SOURCE_PARAMS=()
      if [[ ${#SOURCE_PARTS[@]} -gt 1 ]]; then
        for SOURCE_PARAM in "${SOURCE_PARTS[@]:1}"; do
          SOURCE_PARAM="${SOURCE_PARAM#"${SOURCE_PARAM%%[![:space:]]*}"}"
          SOURCE_PARAM="${SOURCE_PARAM%"${SOURCE_PARAM##*[![:space:]]}"}"
          [[ -n "${SOURCE_PARAM}" ]] && SOURCE_PARAMS+=("${SOURCE_PARAM}")
        done
      fi

      if ! suricata-update enable-source \
        "${SOURCE_NAME}" \
        "${SOURCE_PARAMS[@]}" \
        $DEBUG_FLAG \
        --suricata /usr/bin/suricata-offline \
        --data-dir "${SURICATA_MANAGED_DIR:-/var/lib/suricata}" \
        --config "${SURICATA_UPDATE_CONFIG_FILE:-/etc/suricata/update.yaml}" \
        --suricata-conf "${SURICATA_CONFIG_FILE:-/etc/suricata/suricata.yaml}" 2>&1; then
        echo "WARNING: failed to enable Suricata source '${SOURCE_NAME}', skipping" >&2
      fi
    done
  fi

  suricata-update update \
    $DEBUG_FLAG \
    $OFFLINE_FLAG \
    --suricata /usr/bin/suricata-offline \
    --data-dir "${SURICATA_MANAGED_DIR:-/var/lib/suricata}" \
    --config "${SURICATA_UPDATE_CONFIG_FILE:-/etc/suricata/update.yaml}" \
    --suricata-conf "${SURICATA_CONFIG_FILE:-/etc/suricata/suricata.yaml}" \
    --fail 2>&1 | { grep $UPDATE_IGNORE_FLAG "$UPDATE_IGNORE" || true; }


    SURICATA_RUN_DIR="${SURICATA_RUN_DIR:-}"
    [[ -z "$SURICATA_RUN_DIR" ]] && SURICATA_RUN_DIR="${SUPERVISOR_PATH:-/var/run}/suricata"
    # live capture uses suricata-command.socket, PCAP processing uses suricata-command-N.socket
    for SURICATA_SOCKET in "$SURICATA_RUN_DIR"/suricata-command*.socket; do
      if test -S "$SURICATA_SOCKET" 2>/dev/null; then
        suricatasc "$SURICATA_SOCKET" -c ruleset-reload-nonblocking >/dev/null 2>&1 || true
      fi
    done

else
  exit 1
fi

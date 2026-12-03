#!/bin/bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

set -euo pipefail

# Boot a built dashboards image and prove the custom plugins actually work.
#
# This exists because a green build does not mean a working plugin. Both of
# these shipped from a fully green build:
#
#   - OSD died at startup on "Cannot find module", because tsc emits server
#     code as plain CommonJS and a relative import reached outside the plugin
#     directory, which is the only thing that ships.
#   - the plugin compiled and loaded against a new OSD, but a route the plugin
#     relies on behaved differently.
#
# Static checks cannot see either; see shared/tests/test_dashboards_custom_plugins_build.py
# for what is checked without docker. Run this after a build, and especially
# after bumping OSD_VERSION.
#
#> usage: custom-plugins-smoke-test.sh [image]
#>   image   dashboards image to test (default: the tag docker-compose-dev.yml pins)
#>
#> env:
#>   OPENSEARCH_IMAGE   OpenSearch image for the backing node
#>                      (default: opensearchproject/opensearch:<OSD_VERSION>)
#>   KEEP_CONTAINERS    set to 1 to leave the containers running for inspection

[[ "$(uname -s)" = 'Darwin' ]] && GREP=ggrep || GREP=grep
if ! type "$GREP" >/dev/null 2>&1; then
  echo "$(basename "${BASH_SOURCE[0]}") requires $GREP" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PLUGIN_DOCKERFILE="Dockerfiles/dashboards-plugins.Dockerfile"
COMPOSE_FILE="docker-compose-dev.yml"

IMAGE="${1:-}"
if [[ -z "$IMAGE" ]]; then
  IMAGE="$($GREP -P "^\s+image:.*/malcolm/dashboards:" "$COMPOSE_FILE" | awk '{print $2}' | sort -u | head -n 1)"
fi
if [[ -z "$IMAGE" ]]; then
  echo "Could not determine the dashboards image; pass one as the first argument." >&2
  exit 1
fi

# Match the OpenSearch major/minor to the OSD the plugins were compiled against:
# a mismatched pair fails in ways that look like plugin bugs.
OSD_VERSION="$($GREP -oP '^ARG OSD_VERSION=\K\S+' "$PLUGIN_DOCKERFILE" | head -n 1)"
OPENSEARCH_IMAGE="${OPENSEARCH_IMAGE:-opensearchproject/opensearch:${OSD_VERSION}}"

OS_NAME="custom-plugins-smoke-os-$$"
OSD_NAME="custom-plugins-smoke-osd-$$"
NET_NAME="custom-plugins-smoke-net-$$"

# OpenSearch publishes NO port: it is reachable only by container name on the
# private network below. This runs with the security plugin disabled, and an
# earlier test rig left exactly that configuration reachable on the LAN.
#
# Nothing is published to the host at all, and every request below is made from
# a throwaway container on the same network. That is not only tighter, it is
# also the only thing that works reliably: a published port can accept the
# connection and then hang when a VPN client hijacks the docker subnet's route,
# which presents as http=000 on every check and looks exactly like a dead
# plugin. Talking over the network's own DNS sidesteps the host stack entirely.
OSD_URL="http://${OSD_NAME}:5601"

FAILURES=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1" >&2; FAILURES=$((FAILURES + 1)); }

# curl from inside the network. Uses the OpenSearch image because it is already
# pulled and ships curl, so this adds no image to fetch.
incurl() {
  docker run --rm --network "$NET_NAME" --entrypoint curl "$OPENSEARCH_IMAGE" "$@" 2>/dev/null || true
}

check() { # check <description> <expected-status> <curl-args...>
  local description="$1" expected="$2"
  shift 2
  local actual
  actual="$(incurl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@")"
  if [[ "$actual" == "$expected" ]]; then
    pass "$description ($actual)"
  else
    fail "$description (expected $expected, got $actual)"
  fi
}

cleanup() {
  if [[ "${KEEP_CONTAINERS:-0}" == "1" ]]; then
    echo "KEEP_CONTAINERS=1; leaving $OS_NAME, $OSD_NAME and network $NET_NAME in place"
    return
  fi
  docker rm -f "$OSD_NAME" "$OS_NAME" >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Image:      $IMAGE"
echo "OpenSearch: $OPENSEARCH_IMAGE"
echo

# A private network so the two containers resolve each other by name. Keeps
# OpenSearch off the host entirely, and avoids depending on the bridge
# gateway's address.
docker network create "$NET_NAME" >/dev/null

# Security plugin off: this is a throwaway node, and the point is to exercise
# the custom plugin's own routes rather than OpenSearch's auth. Nothing is
# published, so it is reachable only from the OSD container.
docker run -d --name "$OS_NAME" --network "$NET_NAME" \
  -e discovery.type=single-node \
  -e DISABLE_SECURITY_PLUGIN=true \
  -e DISABLE_INSTALL_DEMO_CONFIG=true \
  -e OPENSEARCH_JAVA_OPTS='-Xms1g -Xmx1g' \
  -e bootstrap.memory_lock=false \
  "$OPENSEARCH_IMAGE" >/dev/null

# Probed from inside the network, since the port is deliberately unpublished.
printf 'waiting for OpenSearch'
OS_UP=0
for _ in $(seq 1 60); do
  if docker run --rm --network "$NET_NAME" "$OPENSEARCH_IMAGE" \
      curl -s -o /dev/null --max-time 5 "http://${OS_NAME}:9200"; then
    OS_UP=1
    break
  fi
  printf '.'
  sleep 5
done
echo
if (( OS_UP == 0 )); then
  echo "OpenSearch did not come up" >&2
  docker logs "$OS_NAME" 2>&1 | tail -20 >&2
  exit 1
fi

docker run -d --name "$OSD_NAME" --network "$NET_NAME" \
  --user 1000 \
  --entrypoint /usr/share/opensearch-dashboards/bin/opensearch-dashboards \
  "$IMAGE" \
  --server.host=0.0.0.0 \
  --opensearch.hosts="http://${OS_NAME}:9200" \
  --opensearch_security.enabled=false >/dev/null

# Wait for the reported state, not merely for the port to answer: OSD serves
# 503 from /api/status and every other route while it initializes, and curl
# exits 0 on any HTTP response. Polling for a reply alone returns here early and
# every later assertion fails with 503, which reads as a broken plugin rather
# than a test that did not wait.
# `|| true` on the curl, and the whole substitution, because set -o pipefail is
# in force: while OSD boots, curl exits non-zero (52/56 — empty reply, reset by
# peer) and would abort the script instead of retrying.
printf 'waiting for OpenSearch Dashboards'
OSD_STATE=''
for _ in $(seq 1 90); do
  OSD_STATE="$(
    incurl -s --max-time 10 "${OSD_URL}/api/status" |
      sed -n 's/.*"overall":{[^}]*"state":"\([a-z]*\)".*/\1/p' | head -n 1
  )" || OSD_STATE=''
  [[ -n "$OSD_STATE" && "$OSD_STATE" != 'red' ]] && break
  printf '.'
  sleep 5
done
echo
if [[ -z "$OSD_STATE" ]]; then
  echo "OpenSearch Dashboards did not report a status" >&2
  docker logs "$OSD_NAME" 2>&1 | tail -30 >&2
  exit 1
fi
echo

echo "startup"
# The crash this script exists for. Checked before anything else, because every
# later assertion would also fail and bury the cause.
if docker logs "$OSD_NAME" 2>&1 | $GREP -qiE 'fatal|cannot find module'; then
  fail "OSD logged a fatal error or an unresolvable require"
  docker logs "$OSD_NAME" 2>&1 | $GREP -iE -m5 -A3 'fatal|cannot find module' >&2
else
  pass "no fatal errors or unresolvable requires in the log"
fi

# OSD_STATE comes from the readiness loop above, which scopes the match to the
# "overall" object. A bare .*"state" pattern matches the first per-plugin status
# instead, and reports whatever that one happens to be.
if [[ "$OSD_STATE" == "green" ]]; then
  pass "overall status green"
else
  fail "overall status is '${OSD_STATE:-unknown}', expected green"
fi

# Only the plugins this repo builds, not the ~17 OSD ships. Taken from the
# source tree rather than from the image, so a plugin that failed to install is
# a missing assertion rather than silently absent from the loop.
CUSTOM_PLUGIN_IDS=()
while IFS= read -r manifest; do
  [[ -n "$manifest" ]] || continue
  CUSTOM_PLUGIN_IDS+=("$(sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$manifest" | head -n 1)")
done < <(ls dashboards/custom-plugins/*/opensearch_dashboards.json 2>/dev/null || true)

if (( ${#CUSTOM_PLUGIN_IDS[@]} == 0 )); then
  echo "No plugins under dashboards/custom-plugins; nothing plugin-specific to test." >&2
  echo "A stock checkout has an empty drop-in dir, so this is expected there." >&2
  exit 0
fi

echo
echo "plugin discovery"
# Present on disk is not the same as loaded: on a version mismatch OSD only
# logs a warning and carries on, so the image is green with the plugin absent.
INSTALLED="$(docker exec "$OSD_NAME" /usr/share/opensearch-dashboards/bin/opensearch-dashboards-plugin list 2>/dev/null || true)"
OSD_LOG="$(docker logs "$OSD_NAME" 2>&1 || true)"
for plugin_id in "${CUSTOM_PLUGIN_IDS[@]}"; do
  if printf '%s\n' "$INSTALLED" | $GREP -q "^${plugin_id}@"; then
    pass "$plugin_id listed by OSD ($(printf '%s\n' "$INSTALLED" | $GREP -m1 "^${plugin_id}@"))"
  else
    fail "$plugin_id not listed by OSD"
  fi
  if printf '%s\n' "$OSD_LOG" | $GREP -q "Starting \[.*${plugin_id}"; then
    pass "$plugin_id in the started plugin set"
  else
    fail "$plugin_id not in the started plugin set"
  fi
  if printf '%s\n' "$OSD_LOG" | $GREP -q "Plugin \"${plugin_id}\" is version"; then
    fail "$plugin_id logged a version-compatibility warning"
  else
    pass "$plugin_id has no version-compatibility warning"
  fi
done

echo
echo "custom-reports routes"
API="${OSD_URL}/api/custom-reports/templates"
XSRF=(-H 'osd-xsrf: true' -H 'Content-Type: application/json')

check "GET templates" 200 "$API"
check "POST a valid template" 200 -X POST "$API" "${XSRF[@]}" \
  --data '{"title":"smoke test","sections":[{"type":"text","content":"hello"}]}'

# The server-side validator must reject what the browser-side one would. These
# are the inputs the image allow-list exists for.
check "POST rejects a javascript: image src" 400 -X POST "$API" "${XSRF[@]}" \
  --data '{"title":"x","sections":[{"type":"image","src":"javascript:alert(1)"}]}'
check "POST rejects an external image src" 400 -X POST "$API" "${XSRF[@]}" \
  --data '{"title":"x","sections":[{"type":"image","src":"https://example.test/p.png"}]}'
check "POST rejects an svg+xml data url" 400 -X POST "$API" "${XSRF[@]}" \
  --data '{"title":"x","sections":[{"type":"image","src":"data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="}]}'
check "POST rejects an unknown field" 400 -X POST "$API" "${XSRF[@]}" \
  --data '{"title":"x","sections":[],"url":"https://example.test"}'

# The reason the validator cannot be bypassed: the saved-object type is hidden,
# so OSD's generic API refuses it. Without this the allow-list above is cosmetic.
check "generic saved-objects API refuses the hidden type" 400 \
  -X POST "${OSD_URL}/api/saved_objects/smart_report_template" "${XSRF[@]}" \
  --data '{"attributes":{"title":"bypass","sections":[{"type":"image","src":"javascript:alert(1)"}]}}'

echo
echo "client bundle"
# The bundle URL carries OSD's own build number, which changes with the OSD
# version — so this also proves the path convention still holds after a bump.
BUILD_NUM="$(incurl -s --max-time 20 "${OSD_URL}/api/status" |
  sed -n 's/.*"build_number":\([0-9]*\).*/\1/p' | head -n 1)" || BUILD_NUM=''
if [[ -z "$BUILD_NUM" ]]; then
  fail "could not read build_number from /api/status"
else
  for plugin_id in "${CUSTOM_PLUGIN_IDS[@]}"; do
    check "$plugin_id bundle is served" 200 \
      "${OSD_URL}/${BUILD_NUM}/bundles/plugin/${plugin_id}/${plugin_id}.plugin.js"
  done
fi

echo
if (( FAILURES > 0 )); then
  echo "FAILED: $FAILURES check(s)" >&2
  exit 1
fi
echo "all checks passed"

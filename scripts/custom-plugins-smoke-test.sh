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
# Bound to loopback, not 0.0.0.0: an earlier test rig left an unauthenticated
# OpenSearch reachable on the LAN.
OS_PORT="${OS_PORT:-19200}"
OSD_PORT="${OSD_PORT:-15601}"

FAILURES=0
pass() { printf '  ok    %s\n' "$1"; }
fail() { printf '  FAIL  %s\n' "$1" >&2; FAILURES=$((FAILURES + 1)); }

check() { # check <description> <expected-status> <curl-args...>
  local description="$1" expected="$2"
  shift 2
  local actual
  actual="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@" || true)"
  if [[ "$actual" == "$expected" ]]; then
    pass "$description ($actual)"
  else
    fail "$description (expected $expected, got $actual)"
  fi
}

cleanup() {
  if [[ "${KEEP_CONTAINERS:-0}" == "1" ]]; then
    echo "KEEP_CONTAINERS=1; leaving $OS_NAME and $OSD_NAME running"
    return
  fi
  docker rm -f "$OSD_NAME" "$OS_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Image:      $IMAGE"
echo "OpenSearch: $OPENSEARCH_IMAGE"
echo

# Security plugin off: this is a throwaway node, and the point is to exercise
# the custom plugin's own routes rather than OpenSearch's auth.
docker run -d --name "$OS_NAME" -p "127.0.0.1:${OS_PORT}:9200" \
  -e discovery.type=single-node \
  -e DISABLE_SECURITY_PLUGIN=true \
  -e DISABLE_INSTALL_DEMO_CONFIG=true \
  -e OPENSEARCH_JAVA_OPTS='-Xms1g -Xmx1g' \
  -e bootstrap.memory_lock=false \
  "$OPENSEARCH_IMAGE" >/dev/null

printf 'waiting for OpenSearch'
for _ in $(seq 1 60); do
  curl -s -o /dev/null "http://127.0.0.1:${OS_PORT}" && break
  printf '.'
  sleep 5
done
echo
if ! curl -s -o /dev/null "http://127.0.0.1:${OS_PORT}"; then
  echo "OpenSearch did not come up" >&2
  docker logs "$OS_NAME" 2>&1 | tail -20 >&2
  exit 1
fi

# The OSD container reaches OpenSearch through the bridge gateway rather than
# localhost, which inside the container is the container itself.
GATEWAY="$(docker network inspect bridge --format '{{(index .IPAM.Config 0).Gateway}}')"

docker run -d --name "$OSD_NAME" -p "127.0.0.1:${OSD_PORT}:5601" --user 1000 \
  --entrypoint /usr/share/opensearch-dashboards/bin/opensearch-dashboards \
  "$IMAGE" \
  --server.host=0.0.0.0 \
  --opensearch.hosts="http://${GATEWAY}:${OS_PORT}" \
  --opensearch_security.enabled=false >/dev/null

printf 'waiting for OpenSearch Dashboards'
for _ in $(seq 1 90); do
  curl -s -o /dev/null "http://127.0.0.1:${OSD_PORT}/api/status" && break
  printf '.'
  sleep 5
done
echo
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

STATE="$(curl -s --max-time 20 "http://127.0.0.1:${OSD_PORT}/api/status" | sed -n 's/.*"state":"\([a-z]*\)".*/\1/p' | head -n 1)"
if [[ "$STATE" == "green" ]]; then
  pass "overall status green"
else
  fail "overall status is '${STATE:-unknown}', expected green"
fi

echo
echo "plugin discovery"
# Every plugin in the drop-in dir must be listed by OSD's own discovery. Present
# on disk is not the same as loaded: on a version mismatch OSD only warns.
INSTALLED="$(docker exec "$OSD_NAME" /usr/share/opensearch-dashboards/bin/opensearch-dashboards-plugin list 2>/dev/null || true)"
while IFS= read -r manifest; do
  [[ -n "$manifest" ]] || continue
  expected="$(docker exec "$OSD_NAME" jq -r '.id + "@" + .version' "$manifest" 2>/dev/null || true)"
  plugin_id="${expected%@*}"
  if printf '%s\n' "$INSTALLED" | $GREP -qxF "$expected"; then
    pass "$expected listed by OSD"
  else
    fail "$expected not listed by OSD"
  fi
  if docker logs "$OSD_NAME" 2>&1 | $GREP -q "Starting \[.*${plugin_id}"; then
    pass "$plugin_id in the started plugin set"
  fi
  # OSD logs this and carries on, so it is green-but-broken rather than a failure.
  if docker logs "$OSD_NAME" 2>&1 | $GREP -q "Plugin \"${plugin_id}\" is version"; then
    fail "$plugin_id logged a version-compatibility warning"
  fi
done < <(docker exec "$OSD_NAME" sh -c 'ls /usr/share/opensearch-dashboards/plugins/*/opensearch_dashboards.json 2>/dev/null' || true)

echo
echo "custom-reports routes"
API="http://127.0.0.1:${OSD_PORT}/api/custom-reports/templates"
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
  -X POST "http://127.0.0.1:${OSD_PORT}/api/saved_objects/smart_report_template" "${XSRF[@]}" \
  --data '{"attributes":{"title":"bypass","sections":[{"type":"image","src":"javascript:alert(1)"}]}}'

echo
echo "client bundle"
BUILD_NUM="$(curl -s --max-time 20 "http://127.0.0.1:${OSD_PORT}/api/status" | sed -n 's/.*"build_number":\([0-9]*\).*/\1/p' | head -n 1)"
while IFS= read -r manifest; do
  [[ -n "$manifest" ]] || continue
  plugin_id="$(docker exec "$OSD_NAME" jq -r '.id' "$manifest" 2>/dev/null || true)"
  [[ -n "$plugin_id" ]] || continue
  check "$plugin_id bundle is served" 200 \
    "http://127.0.0.1:${OSD_PORT}/${BUILD_NUM}/bundles/plugin/${plugin_id}/${plugin_id}.plugin.js"
done < <(docker exec "$OSD_NAME" sh -c 'ls /usr/share/opensearch-dashboards/plugins/*/opensearch_dashboards.json 2>/dev/null' || true)

echo
if (( FAILURES > 0 )); then
  echo "FAILED: $FAILURES check(s)" >&2
  exit 1
fi
echo "all checks passed"

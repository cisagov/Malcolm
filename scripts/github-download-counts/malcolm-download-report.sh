#!/usr/bin/env bash
#
# malcolm-download-report.sh
#
# Wraps `github-download-counts` to tally Malcolm release-artifact downloads
# and Docker image pulls across orgs, then prints the markdown summary
# snippet we paste into reports.
#
# Requires: bash 4+, jq, github-download-counts (on PATH)
#
# Authentication:
#   github-download-counts needs a GitHub personal access token. Set it via
#   GITHUB_TOKEN or GITHUB_OAUTH_TOKEN, or put the token on the first line of
#   a file and point GITHUB_TOKEN_FILE or GITHUB_OAUTH_TOKEN_FILE at it.
#

set -uo pipefail

# ---------------------------------------------------------------------------
# Configuration - edit these to change scope without touching the logic below
# ---------------------------------------------------------------------------

# Orgs to check. Every org here gets BOTH a release-artifacts total and a
# docker-pulls total.
ORGS=(idaholab cisagov)

DATE_FROM='2010-01-01'
DATE_TO='tomorrow'

# Release asset filename patterns (passed as positional regex args)
ASSET_PATTERNS=(
  '^\w+.+\.(iso|xz)(\.01)?$'
  '^malcolm[_-].*\.(zip|tar\.gz)$'
)

# Docker image / tag patterns. "suricata/malcolm/hedgehog" are used as a
# touchpoint: anyone running Malcolm has to pull one of these, so counting
# them approximates "how many people pulled Malcolm via Docker" without
# inflating the number by also counting every other component image.
DOCKER_IMAGE_PATTERN='^malcolm/(suricata|malcolm|hedgehog)'
DOCKER_IMAGE_TAG_PATTERN='^[^@]+'

VERBOSE=0
[[ "${1:-}" == "-v" || "${1:-}" == "--verbose" ]] && VERBOSE=1

# ---------------------------------------------------------------------------
# Sanity checks
# ---------------------------------------------------------------------------

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)

# Prefer github-download-counts on PATH. If it's not there, fall back to a
# github_download_counts.py sitting next to this script.
if command -v github-download-counts >/dev/null 2>&1; then
  GH_DL_COUNTS=(github-download-counts)
elif [[ -f "$SCRIPT_DIR/github_download_counts.py" ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    echo "error: found $SCRIPT_DIR/github_download_counts.py but python3 is not on PATH" >&2
    exit 1
  fi
  GH_DL_COUNTS=(python3 "$SCRIPT_DIR/github_download_counts.py")
else
  echo "error: 'github-download-counts' not found on PATH, and no github_download_counts.py in $SCRIPT_DIR" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "error: required command 'jq' not found on PATH" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# Runs github-download-counts, verifies it returned valid JSON with the
# expected top-level key, and echoes just that key's "total" (0 on any
# failure, with a warning to stderr so a bad org/network blip doesn't kill
# the whole report).
fetch_total() {
  local top_key="$1"; shift
  local raw
  if ! raw=$("${GH_DL_COUNTS[@]}" "$@" 2>&1); then
    echo "warning: ${GH_DL_COUNTS[*]} failed for: $*" >&2
    echo "$raw" >&2
    echo 0
    return
  fi
  if [[ "$VERBOSE" -eq 1 ]]; then
    echo "--- ${GH_DL_COUNTS[*]} $* ---" >&2
    echo "$raw" >&2
  fi
  local total
  total=$(jq -r --arg k "$top_key" '.[$k].total // 0' <<<"$raw" 2>/dev/null)
  if [[ -z "$total" || "$total" == "null" ]]; then
    echo "warning: could not parse '$top_key.total' from output for: $*" >&2
    total=0
  fi
  echo "$total"
}

# ---------------------------------------------------------------------------
# Gather numbers
# ---------------------------------------------------------------------------

declare -A assets_total
declare -A pulls_total
grand_assets=0
grand_pulls=0

for ORG in "${ORGS[@]}"; do
  a=$(fetch_total release_assets \
        -r "${ORG}/Malcolm" \
        --date-from "$DATE_FROM" --date-to "$DATE_TO" \
        -a "${ASSET_PATTERNS[@]}")

  p=$(fetch_total image_pulls \
        -r "${ORG}/Malcolm" \
        --date-from "$DATE_FROM" --date-to "$DATE_TO" \
        --image "$DOCKER_IMAGE_PATTERN" --image-tag "$DOCKER_IMAGE_TAG_PATTERN")

  assets_total["$ORG"]="$a"
  pulls_total["$ORG"]="$p"
  grand_assets=$(( grand_assets + a ))
  grand_pulls=$(( grand_pulls + p ))
done

# ---------------------------------------------------------------------------
# Emit the markdown report
# ---------------------------------------------------------------------------

for ORG in "${ORGS[@]}"; do
  echo "* \`${ORG}\`"
  echo "    * release artifacts: ${assets_total[$ORG]}"
  echo "    * docker image pulls: ${pulls_total[$ORG]}"
done
echo "* totals"
echo "    * release artifacts: ${grand_assets}"
echo "    * docker image pulls: ${grand_pulls}"

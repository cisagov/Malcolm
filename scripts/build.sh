#!/bin/bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

if [ -z "$BASH_VERSION" ]; then
  echo "Wrong interpreter, please run \"$0\" with bash"
  exit 1
fi

[[ "$(uname -s)" = 'Darwin' ]] && REALPATH=grealpath || REALPATH=realpath
[[ "$(uname -s)" = 'Darwin' ]] && DIRNAME=gdirname || DIRNAME=dirname
[[ "$(uname -s)" = 'Darwin' ]] && GREP=ggrep || GREP=grep
if ! (type "$REALPATH" && type "$DIRNAME" && type "$GREP") > /dev/null; then
  echo "$(basename "${BASH_SOURCE[0]}") requires $REALPATH and $DIRNAME and $GREP"
  exit 1
fi

MALCOLM_CONTAINER_RUNTIME="${MALCOLM_CONTAINER_RUNTIME:-docker}"
DOCKER_COMPOSE_BIN=()
if $MALCOLM_CONTAINER_RUNTIME compose version >/dev/null 2>&1; then
  DOCKER_COMPOSE_BIN=($MALCOLM_CONTAINER_RUNTIME compose)
  DOCKER_BIN=$MALCOLM_CONTAINER_RUNTIME
elif ${MALCOLM_CONTAINER_RUNTIME}-compose version >/dev/null 2>&1; then
  DOCKER_COMPOSE_BIN=("${MALCOLM_CONTAINER_RUNTIME}-compose")
  DOCKER_BIN=$MALCOLM_CONTAINER_RUNTIME
elif $GREP -q Microsoft /proc/version; then
  if docker.exe compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE_BIN=(docker.exe compose)
    DOCKER_BIN=docker.exe
  elif docker-compose.exe version >/dev/null 2>&1; then
    DOCKER_COMPOSE_BIN=(docker-compose.exe)
    DOCKER_BIN=docker.exe
  fi
fi

IMAGE_ARCH_SUFFIX="$(uname -m | sed 's/^x86_64$//' | sed 's/^arm64$/-arm64/' | sed 's/^aarch64$/-arm64/')"

#> --custom-plugins   build OpenSearch Dashboards with the custom plugins under
#>                    dashboards/custom-plugins (default: no)
# Off by default so this tree always builds a vanilla Malcolm: a plugin that
# fails to compile, or misbehaves at runtime, must never be able to break a
# stock build or be mistaken for one. Plugins are compiled from source against
# the matching OSD version, which adds ~10-15 min to a cold dashboards build.
#
# Which plugins get built is not configured here and no plugin is named
# anywhere: the Dockerfile builds every directory under
# dashboards/custom-plugins that has an opensearch_dashboards.json, and each
# directory brings its own package.json + package-lock.json for its runtime
# dependencies. This flag only controls whether that plugin build runs at all.
MALCOLM_CUSTOM_PLUGINS="${MALCOLM_CUSTOM_PLUGINS:-false}"
CUSTOM_PLUGINS_DOCKERFILE="Dockerfiles/dashboards-plugins.Dockerfile"

#> --pull-base        pull the published dashboards image instead of building
#>                    it, then layer the plugins onto it (default: no; only
#>                    applies with --custom-plugins)
# The plugin image is an overlay on whatever dashboards.Dockerfile produces, so
# when that file is unmodified the published image is the same thing — pulling
# it skips a full base build. It does NOT skip compiling the plugins: the
# runtime image ships no optimizer, no rspack/babel and no TypeScript sources,
# so stage 1 still clones OSD and bootstraps it.
#
# Off by default, and refused below if dashboards.Dockerfile differs from
# upstream: pulling a published base while the local recipe has diverged would
# silently ignore those local changes.
MALCOLM_PULL_BASE="${MALCOLM_PULL_BASE:-false}"
DASHBOARDS_DOCKERFILE="Dockerfiles/dashboards.Dockerfile"

# Accept the flags anywhere in the arguments and strip them, so the positional
# "[config-file] [service...]" contract below is unchanged.
BUILD_ARGS=()
for arg in "$@"; do
  case "$arg" in
    --custom-plugins)
      MALCOLM_CUSTOM_PLUGINS=true
      ;;
    --no-custom-plugins)
      MALCOLM_CUSTOM_PLUGINS=false
      ;;
    --pull-base)
      MALCOLM_PULL_BASE=true
      ;;
    --no-pull-base)
      MALCOLM_PULL_BASE=false
      ;;
    *)
      BUILD_ARGS+=("$arg")
      ;;
  esac
done
set -- "${BUILD_ARGS[@]}"

CONFIG_FILE_TMP=
if [[ -f "$1" ]]; then
  CONFIG_FILE="$1"
  IMAGE_ARCH_SUFFIX_NEEDED=0
  shift # use remainder of arguments for services
else
  CONFIG_FILE="docker-compose-dev.yml"
  if [[ -n "$IMAGE_ARCH_SUFFIX" ]]; then
    TMP_UID="$(tr -dc A-Za-z0-9 </dev/urandom 2>/dev/null | head -c 8; echo)"
    (( ${#TMP_UID} == 8 )) || TMP_UID=$RANDOM
    CONFIG_FILE_TMP="docker-compose-dev-$TMP_UID.yml"
  fi
fi
if [[ -d "${MALCOLM_CONFIG_DIR:-}" ]]; then
  CONFIG_ENV_DIR=${MALCOLM_CONFIG_DIR}
else
  CONFIG_ENV_DIR="$($DIRNAME $($REALPATH -e "${CONFIG_FILE}"))"/config
fi

function filesize_in_image() {
  FILESPEC="$2"
  IMAGE="$($GREP -P "^\s+image:.*$1" "$CONFIG_FILE" | awk '{print $2}' | sort -u)"
  SIZE="$($DOCKER_BIN run --rm --pull never --entrypoint /bin/sh "$IMAGE" -c "stat --printf='%s' \"$FILESPEC\" 2>/dev/null || stat -c '%s' \"$FILESPEC\" 2>/dev/null" 2>/dev/null)"

  if [[ "$SIZE" =~ ^[0-9]+$ ]]; then
    echo "$SIZE"
  else
    echo 0
  fi
}

function dirsize_in_image() {
  FILESPEC="$2"
  IMAGE="$($GREP -P "^\s+image:.*$1" "$CONFIG_FILE" | awk '{print $2}' | sort -u)"
  KBYTES="$($DOCKER_BIN run --rm --pull never --entrypoint /bin/sh "$IMAGE" -c "du -sk \"$FILESPEC\" 2>/dev/null | cut -f1" 2>/dev/null)"

  if [[ "$KBYTES" =~ ^[0-9]+$ ]]; then
    echo $((KBYTES * 1024))
  else
    echo 0
  fi
}

function _cleanup {
  [[ -f "$CONFIG_FILE_TMP" ]] && rm -f "$CONFIG_FILE_TMP"
}

# force-navigate to Malcolm base directory (parent of scripts/ directory)
SCRIPT_PATH="$($DIRNAME $($REALPATH -e "${BASH_SOURCE[0]}"))"
pushd "$SCRIPT_PATH/.." >/dev/null 2>&1

# if we need to, make sure the images in the config file has the right arch suffix on them
if [[ -n "$CONFIG_FILE_TMP" ]] && [[ -n "$IMAGE_ARCH_SUFFIX" ]]; then
  cp "$CONFIG_FILE" "$CONFIG_FILE_TMP"
  sed -i "/^[[:space:]]*image:/ s/\$/$IMAGE_ARCH_SUFFIX/" "$CONFIG_FILE_TMP"
  CONFIG_FILE="$CONFIG_FILE_TMP"
fi
trap "_cleanup" EXIT

if [[ "$MALCOLM_CUSTOM_PLUGINS" == "true" ]] && [[ ! -f "$CUSTOM_PLUGINS_DOCKERFILE" ]]; then
  echo "--custom-plugins was given but $CUSTOM_PLUGINS_DOCKERFILE does not exist." >&2
  exit 1
fi

if [[ "$MALCOLM_PULL_BASE" == "true" ]]; then
  if [[ "$MALCOLM_CUSTOM_PLUGINS" != "true" ]]; then
    echo "--pull-base only applies with --custom-plugins: without it there is no" >&2
    echo "overlay to layer, and the normal build already pulls what it needs." >&2
    exit 1
  fi
  # Refuse if the local recipe has diverged from what the published image was
  # built from, so a pull cannot silently discard someone's local change.
  # Nothing to compare against without the upstream remote, so skip the check
  # rather than fail: the flag is opt-in and the operator asked for a pull.
  if git rev-parse --verify --quiet upstream/main >/dev/null 2>&1; then
    if ! git diff --quiet upstream/main -- "$DASHBOARDS_DOCKERFILE" 2>/dev/null; then
      echo "--pull-base refused: $DASHBOARDS_DOCKERFILE differs from upstream/main," >&2
      echo "so the published image is not what this tree would build. Drop the flag" >&2
      echo "to build the base locally." >&2
      exit 1
    fi
  else
    echo "--pull-base: no upstream/main to compare $DASHBOARDS_DOCKERFILE against;" >&2
    echo "trusting the published image matches this tree." >&2
  fi
fi

# make sure docker is installed, at this point it's required
if ! $DOCKER_BIN info >/dev/null 2>&1 ; then
  echo "Docker is not installed, or not runable as this user."
  echo "Install Docker (install.py may help with that) and try again."
  exit 1
fi

# make sure docker compose is installed, at this point it's required
if (( ${#DOCKER_COMPOSE_BIN[@]} == 0 )); then
  echo "Docker Compose is not installed, or not runable as this user."
  echo "Install Docker Compose (install.py may help with that) and try again."
  exit 1
fi

unset CONFIRMATION
read -p "Malcolm Docker images will now be built and/or pulled, force full clean (non-cached) rebuild [y/N]? " CONFIRMATION
CONFIRMATION=${CONFIRMATION:-N}

# e.g., linux/amd64 or linux/arm64
TARGET_PLATFORM=linux/$(uname -m | sed 's/x86_64/amd64/' | sed 's/aarch64/arm64/')
BUILD_DATE="$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
MALCOLM_VERSION="$($GREP -P "^\s+image:.*/malcolm/" "$CONFIG_FILE" | awk '{print $2}' | cut -d':' -f2 | uniq -c | sort -nr | awk '{print $2}' | head -n 1)"
VCS_REVISION="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

mkdir -p ./config
pushd ./config >/dev/null 2>&1
for EXAMPLE_FILE in *.example; do
  ENV_FILE="${EXAMPLE_FILE%.*}"
  [[ -f "$ENV_FILE" ]] || cp -n "$EXAMPLE_FILE" "$ENV_FILE"
done
popd >/dev/null 2>&1

# MaxMind now requires a (free) license key to download the free versions of their GeoIP databases.
if [ ${#MAXMIND_GEOIP_DB_LICENSE_KEY} -gt 1 ]; then
  # prefer a local environment variable
  MAXMIND_API_KEY="$MAXMIND_GEOIP_DB_LICENSE_KEY"
elif [[ -f "${CONFIG_ENV_DIR}"/arkime-secret.env ]]; then
  # but default to what they have saved in ./config/arkime-secret.env
  MAXMIND_API_KEY="$($GREP -P "^\s*MAXMIND_GEOIP_DB_LICENSE_KEY\s*=\s*" "${CONFIG_ENV_DIR}"/arkime-secret.env | cut -d= -f2 | tr -d '[:space:]'\'\" | head -n 1)"
else
  MAXMIND_API_KEY=""
fi
if [ ${#MAXMIND_GEOIP_DB_ACCOUNT_ID} -gt 1 ]; then
  # prefer a local environment variable
  MAXMIND_ACCOUNT_ID="$MAXMIND_GEOIP_DB_ACCOUNT_ID"
elif [[ -f "${CONFIG_ENV_DIR}"/arkime-secret.env ]]; then
  # but default to what they have saved in ./config/arkime-secret.env
  MAXMIND_ACCOUNT_ID="$($GREP -P "^\s*MAXMIND_GEOIP_DB_ACCOUNT_ID\s*=\s*" "${CONFIG_ENV_DIR}"/arkime-secret.env | cut -d= -f2 | tr -d '[:space:]'\'\" | head -n 1)"
else
  MAXMIND_ACCOUNT_ID=""
fi

# Credentials are passed to the build as BuildKit secrets sourced from these environment
#   variables (see the top-level "secrets:" section of the compose file) rather than as
#   --build-arg values, so they don't appear on the command line or in the image history.
export GITHUB_TOKEN="${GITHUB_TOKEN:-}"
export MAXMIND_GEOIP_DB_ACCOUNT_ID="$MAXMIND_ACCOUNT_ID"
export MAXMIND_GEOIP_DB_LICENSE_KEY="$MAXMIND_API_KEY"
export MAXMIND_GEOIP_DB_ALTERNATE_DOWNLOAD_URL="${MAXMIND_GEOIP_DB_ALTERNATE_DOWNLOAD_URL:-}"

# The dashboards image name, as pinned by the compose file. Needed before the
# build when --pull-base is set, and again afterwards as the overlay's base.
DASHBOARDS_IMAGE="$($GREP -P "^\s+image:.*/malcolm/dashboards:" "$CONFIG_FILE" | awk '{print $2}' | sort -u | head -n 1)"

# build the image(s)
DOCKER_COMPOSE_COMMAND=("${DOCKER_COMPOSE_BIN[@]}" --profile malcolm -f "$CONFIG_FILE")
BUILD_FLAGS=()
[[ $CONFIRMATION =~ ^[Yy] ]] && BUILD_FLAGS+=(--force-rm --no-cache)

# With --pull-base, fetch the published dashboards image rather than building
# it, and drop it from the compose build. Only possible when the service set was
# left implicit: naming services explicitly is a request to build those, and
# silently substituting a pull for one of them would be surprising.
COMPOSE_BUILD_SERVICES=("$@")
if [[ "$MALCOLM_PULL_BASE" == "true" ]]; then
  if [[ -z "$DASHBOARDS_IMAGE" ]]; then
    echo "--pull-base: could not determine the dashboards image name from \"$CONFIG_FILE\"." >&2
    exit 1
  fi
  echo "Pulling $DASHBOARDS_IMAGE to use as the custom-plugins base"
  $DOCKER_BIN pull "$DASHBOARDS_IMAGE" || exit 1

  # Drop dashboards from the compose build — rebuilding it would discard the
  # image just pulled, which is the whole point of the flag.
  #
  # When no services were named, enumerate them to build everything else;
  # compose has no "all but this one" selector. A read loop rather than
  # mapfile, because this script already assumes it may be running under
  # macOS's bash 3.2 (see the Darwin $REALPATH/$GREP indirection above).
  COMPOSE_BUILD_SERVICES=()
  if (( $# == 0 )); then
    while IFS= read -r _svc; do
      [[ -n "$_svc" ]] && COMPOSE_BUILD_SERVICES+=("$_svc")
    done < <("${DOCKER_COMPOSE_COMMAND[@]}" config --services 2>/dev/null | $GREP -vx dashboards)
    if (( ${#COMPOSE_BUILD_SERVICES[@]} == 0 )); then
      echo "--pull-base: could not enumerate compose services to build." >&2
      exit 1
    fi
  else
    for _svc in "$@"; do
      [[ "$_svc" == dashboards ]] && continue
      COMPOSE_BUILD_SERVICES+=("$_svc")
    done
    # Only dashboards was asked for, so there is nothing left to build: the
    # pulled base goes straight to the overlay below. An empty service list
    # would make compose build everything, so skip the compose step entirely.
    if (( ${#COMPOSE_BUILD_SERVICES[@]} == 0 )); then
      SKIP_COMPOSE_BUILD=true
    fi
  fi
fi
SKIP_COMPOSE_BUILD="${SKIP_COMPOSE_BUILD:-false}"

if [[ "$SKIP_COMPOSE_BUILD" != "true" ]]; then
  "${DOCKER_COMPOSE_COMMAND[@]}" --progress=plain build "${BUILD_FLAGS[@]}" \
    --build-arg TARGETPLATFORM="$TARGET_PLATFORM" \
    --build-arg BUILD_DATE="$BUILD_DATE" \
    --build-arg MALCOLM_VERSION="$MALCOLM_VERSION" \
    --build-arg VCS_REVISION="$VCS_REVISION" \
    "${COMPOSE_BUILD_SERVICES[@]}"
fi

# Layer the custom plugins onto the dashboards image just built. This runs after
# compose rather than as part of it because the plugin image is an overlay on
# the dashboards image, and compose has no way to express that ordering.
# Re-tagging in place keeps the compose file's image: reference correct, so
# everything downstream (start.sh, the packager, k8s) is unaffected.
if [[ "$MALCOLM_CUSTOM_PLUGINS" == "true" ]] && \
   ( (( $# == 0 )) || printf '%s\n' "$@" | $GREP -qx dashboards ); then
  if [[ -z "$DASHBOARDS_IMAGE" ]]; then
    echo "Could not determine the dashboards image name from \"$CONFIG_FILE\"." >&2
    exit 1
  fi
  echo "Building custom OpenSearch Dashboards plugins into $DASHBOARDS_IMAGE"
  $DOCKER_BIN build "${BUILD_FLAGS[@]}" \
    --progress=plain \
    -f "$CUSTOM_PLUGINS_DOCKERFILE" \
    --build-arg DASHBOARDS_IMAGE="$DASHBOARDS_IMAGE" \
    --build-arg BUILD_DATE="$BUILD_DATE" \
    --build-arg MALCOLM_VERSION="$MALCOLM_VERSION" \
    --build-arg VCS_REVISION="$VCS_REVISION" \
    -t "$DASHBOARDS_IMAGE" \
    . || exit 1
fi

if (( $# == 0 )); then
  # if we built *all* the images, we're going to do some validation that some things got pulled/built correctly
  FILES_IN_IMAGES=(
    "/usr/share/filebeat-logs/filebeat-logs.yml;filebeat-oss"
    "/var/www/upload/filepond/dist/filepond.js;file-upload"
    "/opt/freq_server/freq_server.py;freq"
    "/filescan/filescan-config.yml;filescan"
    "/var/www/htadmin/htadmin.php;htadmin"
    "/etc/ip_protocol_name_to_number.yaml;logstash"
    "/etc/vendor_macs.yaml;logstash"
    "/opt/arkime/etc/GeoLite2-ASN.mmdb;arkime"
    "/opt/arkime/etc/GeoLite2-Country.mmdb;arkime"
    "/opt/arkime/etc/ipv4-address-space.csv;arkime"
    "/opt/arkime/etc/oui.txt;arkime"
    "/opt/arkime/bin/capture;arkime"
    "/opt/netbox-devicetype-library-import/repo/schema/components.json;netbox"
    "/usr/local/zeek/bin/zeek;zeek"
    "/usr/local/zeek/bin/spicyz;zeek"
    "/usr/local/zeek/share/zeek/site/iana_service_map.txt;zeek"
    "/usr/share/nginx/html/index.html;nginx-proxy"
  )
  for i in ${FILES_IN_IMAGES[@]}; do
    FILE="$(echo "$i" | cut -d';' -f1)"
    IMAGE="$(echo "$i" | cut -d';' -f2)"
    (( "$(filesize_in_image $IMAGE "$FILE")" > 0 )) || { echo "Failed to create \"$FILE\" in \"$IMAGE\""; exit 1; }
  done

  DIRS_IN_IMAGES=(
    "/var/lib/clamav;strelka-backend;100000000"
  )
  for i in ${DIRS_IN_IMAGES[@]}; do
    DIR="$(echo "$i" | cut -d';' -f1)"
    IMAGE="$(echo "$i" | cut -d';' -f2)"
    MINSIZE="$(echo "$i" | cut -d';' -f3)"
    (( "$(dirsize_in_image $IMAGE "$DIR")" > $MINSIZE )) || { echo "Failed to create \"$DIR\" in \"$IMAGE\""; exit 1; }
  done
fi

#!/bin/bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

if [ -z "$BASH_VERSION" ]; then
  echo "Wrong interpreter, please run \"$0\" with bash"
  exit 1
fi

set -e
set -u
set -o pipefail

ENCODING="utf-8"

# options
# -v      (verbose)

# parse command-line options
VERBOSE_FLAG=""
REVISION="${VCS_REVISION:-$( git rev-parse --short HEAD 2>/dev/null || true )}"
MALCOLM_VERSION=""
REPOSITORY_NAME=""
SITEMAP_URL=""
DEFAULT_BRANCH=""
TOKEN="${GITHUB_TOKEN:-}"
LOG_BASE_DIR=$(pwd)
while getopts 'vr:t:n:b:s:m:' OPTION; do
  case "$OPTION" in
    v)
      set -x
      VERBOSE_FLAG="-v"
      ;;

    r)
      REVISION="$OPTARG"
      ;;

    n)
      REPOSITORY_NAME="$OPTARG"
      ;;

    b)
      DEFAULT_BRANCH="$OPTARG"
      ;;

    s)
      SITEMAP_URL="$OPTARG"
      ;;

    t)
      TOKEN="$OPTARG"
      ;;

    m)
      MALCOLM_VERSION="$OPTARG"
      ;;

    ?)
      echo "script usage: $(basename $0) [-v (verbose)] [-m Malcolm version] [-r revision] [-n repository-name] [-o owner-name] [-b default-branch] [-t github-token] [-s sitemap-url]" >&2
      exit 1
      ;;
  esac
done
shift "$(($OPTIND -1))"

# cross-platform GNU gnonsense for core utilities
[[ "$(uname -s)" = 'Darwin' ]] && REALPATH=grealpath || REALPATH=realpath
[[ "$(uname -s)" = 'Darwin' ]] && DIRNAME=gdirname || DIRNAME=dirname
[[ "$(uname -s)" = 'Darwin' ]] && GREP=ggrep || GREP=grep
[[ "$(uname -s)" = 'Darwin' ]] && AWK=gawk || AWK=awk
[[ "$(uname -s)" = 'Darwin' ]] && SED=gsed || SED=sed
[[ "$(uname -s)" = 'Darwin' ]] && FIND=gfind || FIND=find
if ! (command -v "$REALPATH" && command -v "$DIRNAME" && command -v "$GREP" && command -v "$SED" && command -v "$FIND") > /dev/null; then
  echo "$(basename "${BASH_SOURCE[0]}") requires $REALPATH and $DIRNAME and $GREP and $SED and $FIND"
  exit 1
fi

# ensure docker (or podman, whatever) exists, too
if $GREP -q Microsoft /proc/version && docker.exe version >/dev/null 2>&1; then
  DOCKER_BIN=docker.exe
  SUDO_CMD=
elif podman version >/dev/null 2>&1; then
  DOCKER_BIN=podman
  SUDO_CMD=
elif docker version >/dev/null 2>&1; then
  DOCKER_BIN=docker
  SUDO_CMD=sudo
else
  echo "$(basename "${BASH_SOURCE[0]}") requires docker or podman"
  exit 1
fi

################################################################################
# cleanup temporary directory, if any
WORKDIR="$(mktemp -d -t malcolm-docs-XXXXXX)"

function _cleanup {
  if [[ -d "$WORKDIR" ]] && ! rm -rf "$WORKDIR"; then
   echo "Failed to remove temporary directory '$WORKDIR'" >&2
  fi
}

trap "_cleanup" EXIT

# force-navigate to Malcolm base directory (parent of scripts/ directory)
RUN_PATH="$(pwd)"
SCRIPT_PATH="$($DIRNAME $($REALPATH -e "${BASH_SOURCE[0]}"))"
pushd "$SCRIPT_PATH/.." >/dev/null 2>&1

# clean up old documentation builds
[[ -d ./_site/ ]] && rm -rf ./_site/

# copy just what's needed for documentation into temporary working directory and build there
cp $VERBOSE_FLAG -r README.md _includes _layouts _config.yml Gemfile docs "$WORKDIR"
pushd "$WORKDIR" >/dev/null 2>&1

# if the revision commit has been specified, replace references to site.github.build_revision with it
[[ -n "$REVISION" ]] && $FIND . -type f -name "*.md" -exec $SED -i "s/{{[[:space:]]*site.github.build_revision[[:space:]]*}}/$REVISION/g" "{}" \;

# convert documentation PNG images to lossless WebP and rewrite references to them,
#   in a throwaway container so the host doesn't need ImageMagick (or care whether it's v6 or v7)
#   DOCS_IMAGES_EXCLUDE, DOCS_IMAGES_WEBP_METHOD and DOCS_IMAGES_JOBS pass through if set
$DOCKER_BIN run --rm \
  -v "$(pwd)":/site \
  -v "$SCRIPT_PATH/../shared/bin/docs-convert-images.sh":/usr/local/bin/docs-convert-images.sh:ro \
  -e DOCS_IMAGES_EXCLUDE -e DOCS_IMAGES_WEBP_METHOD -e DOCS_IMAGES_JOBS \
  --entrypoint=/bin/sh \
  alpine:3.25 \
  -c "apk add --no-cache --quiet bash imagemagick imagemagick-webp sed && bash /usr/local/bin/docs-convert-images.sh $VERBOSE_FLAG /site"

# Only load yq if we need to change _config.yml. A clean documentation build
# should not make an unnecessary network request just to fetch the tool.
if [[ -n "$REPOSITORY_NAME" || -n "$DEFAULT_BRANCH" || -n "$SITEMAP_URL" || -n "$MALCOLM_VERSION" ]]; then
  if command -v yq >/dev/null 2>&1; then
    YQ=yq
  else
    YQ="$WORKDIR"/yq
    # Use the shared version and checksum pins before executing.
    "$SCRIPT_PATH/install-verified-docs-yq.sh" "$YQ"
  fi

  [[ -n "$REPOSITORY_NAME" ]] && "$YQ" eval --inplace ".\"repository\"=\"$REPOSITORY_NAME\""               ./_config.yml
  [[ -n "$DEFAULT_BRANCH" ]] &&  "$YQ" eval --inplace ".\"github\".\"default_branch\"=\"$DEFAULT_BRANCH\"" ./_config.yml
  [[ -n "$SITEMAP_URL" ]] &&     "$YQ" eval --inplace ".\"url\"=\"$SITEMAP_URL\""                          ./_config.yml
  [[ -n "$MALCOLM_VERSION" ]] && "$YQ" eval --inplace ".\"malcolm\".\"version\"=\"$MALCOLM_VERSION\""      ./_config.yml

  : # A false condition on the final override must not stop a set -e build.
fi # end of optional _config.yml overrides

# pass GitHub API token through to Jekyll if it's available
if [[ -n "${TOKEN:-}" ]]; then
  TOKEN_ARGS=(-e JEKYLL_GITHUB_TOKEN="$TOKEN")
else
  TOKEN_ARGS=()
fi
# run jekyll docker container to generate HTML version of the documentation
$DOCKER_BIN run --rm -v "$(pwd)":/site "${TOKEN_ARGS[@]}" --entrypoint="docker-entrypoint.sh" ghcr.io/mmguero-dev/jekyll:latest@sha256:8649ddf866df7b79d1d297b3b6eaff91cde1fbde01f1f4406625e254584c9eca bundle exec jekyll build

# clean up some files no longer needed
$FIND ./_site/ -type f -name "*.md" -delete

# grab some stuff for airgapped use
curl -sSL -o ./_site/assets/css/font-awesome-css.min.css https://use.fontawesome.com/releases/v4.7.0/css/font-awesome-css.min.css
curl -sSL https://use.fontawesome.com/285a5794ed.js | $AWK '
/window\.FontAwesomeCdnConfig *= *{/ {
  in_obj = 1
  depth = gsub(/{/, "{") - gsub(/}/, "}")
  next
}
in_obj {
  depth += gsub(/{/, "{") - gsub(/}/, "}")
  if (depth <= 0) in_obj = 0
  next
}
{ print }
' > ./_site/assets/js/fontawesome_285a5794ed.js
chmod 644 ./_site/assets/js/*.* ./_site/assets/css/*.*

# TODO: can we get this to run mapping UID so it doesn't have to be sudo'd?
$SUDO_CMD chown -R $(id -u):$(id -g) ./_site/

popd >/dev/null 2>&1

# copy built documentation from work directory
cp $VERBOSE_FLAG -r "$WORKDIR"/_site/ ./

popd >/dev/null 2>&1
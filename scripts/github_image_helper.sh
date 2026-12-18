#!/usr/bin/env bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

if [ -z "$BASH_VERSION" ]; then
  echo "Wrong interpreter, please run \"$0\" with bash"
  exit 1
fi

[[ "$(uname -s)" = 'Darwin' ]] && REALPATH=grealpath || REALPATH=realpath
[[ "$(uname -s)" = 'Darwin' ]] && DIRNAME=gdirname || DIRNAME=dirname
[[ "$(uname -s)" = 'Darwin' ]] && GREP=ggrep || GREP=grep
if ! (type "$REALPATH" && type "$DIRNAME" && type "$GREP" && type git) > /dev/null; then
  echo "$(basename "${BASH_SOURCE[0]}") requires $REALPATH and $DIRNAME and $GREP and git"
  exit 1
fi
SCRIPT_PATH="$($DIRNAME $($REALPATH -e "${BASH_SOURCE[0]}"))"
MALCOLM_CONTAINER_RUNTIME="${MALCOLM_CONTAINER_RUNTIME:-docker}"

set -uo pipefail
shopt -s nocasematch
ENCODING="utf-8"

if [ -t 0 ] ; then
  INTERACTIVE_SHELL=yes
  QUIET_PULL_FLAG=
else
  INTERACTIVE_SHELL=no
  QUIET_PULL_FLAG=--quiet
fi

# get the nth column of output
function _cols() {
  first="awk '{print "
  last="}'"
  cmd="${first}"
  commatime=""
  for var in "$@"; do
    if [ -z $commatime ]; then
      commatime="no"
      cmd=${cmd}\$${var}
    else
      cmd=${cmd}\,\$${var}
    fi
  done
  cmd="${cmd}${last}"
  eval $cmd
}

# get the current git working copy's branch (e.g., main)
function _gitbranch() {
  pushd "$SCRIPT_PATH/.." >/dev/null 2>&1
  git rev-parse --abbrev-ref HEAD
  popd >/dev/null 2>&1
}

# get the current git working copy's remote name (e.g., origin)
function _gitremote() {
  pushd "$SCRIPT_PATH/.." >/dev/null 2>&1
  git branch -vv | $GREP "^\*" | cut -d "[" -f2 | cut -d "]" -f1 | cut -d "/" -f1
  popd >/dev/null 2>&1
}

# get the current git working copy's top-level directory
function _gittoplevel() {
  pushd "$SCRIPT_PATH/.." >/dev/null 2>&1
  git rev-parse --show-toplevel
  popd >/dev/null 2>&1
}

# get the current git working copy's remote "owner" (github user or organization, e.g., johndoe)
function _gitowner() {
  pushd "$SCRIPT_PATH/.." >/dev/null 2>&1
  git remote get-url "$(_gitremote)" | sed 's@.*github\.com/@@' | cut -d'/' -f1
  popd >/dev/null 2>&1
}

# get the current git working copy's remote repository name (e.g., malcolm)
function _gitreponame() {
  pushd "$SCRIPT_PATH/.." >/dev/null 2>&1
  git remote get-url "$(_gitremote)" | sed 's@.*github\.com/@@' | cut -d'/' -f2
  popd >/dev/null 2>&1
}

# get the current git working copy's Malcolm version (grepped from docker-compose.yml, e.g., 5.0.3)
function _malcolmversion() {
  $GREP -P "^\s+image:.*/malcolm" "$(_gittoplevel)"/docker-compose.yml | awk '{print $2}' | cut -d':' -f2 | sed 's/-[^-]*$//' | uniq -c | sort -nr | awk '{print $2}' | head -n 1
}

################################################################################
# cleanup temporary directory, if any
WORKDIR="$(mktemp -d -t malcolm-github-XXXXXX)"

function _cleanup {
  if [[ -d "$WORKDIR" ]] && ! rm -rf "$WORKDIR"; then
   echo "Failed to remove temporary directory '$WORKDIR'" >&2
  fi
}

################################################################################
# pull ghcr.io/$OWNER/$IMG:$BRANCH for each image in docker-compose.yml and re-tag as ghcr.io/idaholab/$IMG:$VERSION
# e.g., pull ghcr.io/johndoe/malcolm/arkime:main and tag as ghcr.io/idaholab/malcolm/arkime:5.0.3
function _PullAndTagGithubWorkflowBuild() {
  BRANCH="$(_gitbranch)"
  VERSION="$(_malcolmversion)"
  OWNER="$(_gitowner)"
  IMAGE=$1

  $MALCOLM_CONTAINER_RUNTIME pull $QUIET_PULL_FLAG ghcr.io/"$OWNER"/"$IMAGE":"${BRANCH}" && \
    $MALCOLM_CONTAINER_RUNTIME tag ghcr.io/"$OWNER"/"$IMAGE":"${BRANCH}" ghcr.io/idaholab/"$IMAGE":"${VERSION}"
}

# list the images in docker-compose.yml without registry/owner or tag (e.g., malcolm/arkime)
function _composeimages() {
  $GREP image: "$(_gittoplevel)"/docker-compose.yml | _cols 2 | cut -d: -f1 | sort -u | sed "s/.*\/\(malcolm\)/\1/"
}

# Raspberry Pi image variants as <model>-<os> (e.g., 4-trixie), read from the build matrix of
#   the workflow that builds the ghcr.io/$OWNER/malcolm/hedgehog-raspi-<model>-<os> wrapper images
function _raspivariants() {
  awk '
    /^[[:space:]]*-[[:space:]]*rpi_model:/ { model = $NF; gsub(/["\047]/, "", model) }
    /^[[:space:]]*rpi_os:/ && model != "" { os = $NF; gsub(/["\047]/, "", os); print model "-" os; model = "" }
  ' "$(_gittoplevel)"/.github/workflows/hedgehog-raspi-build-docker-wrap-push-ghcr.yml 2>/dev/null
}

# list the installer ISO and Raspberry Pi image wrapper images (e.g., malcolm/hedgehog-raspi-4-trixie)
function _isowrapperimages() {
  echo malcolm/malcolm
  echo malcolm/hedgehog
  for VARIANT in $(_raspivariants); do
    echo "malcolm/hedgehog-raspi-$VARIANT"
  done
}

function PullAndTagGithubWorkflowImages() {
  BRANCH="$(_gitbranch)"
  VERSION="$(_malcolmversion)"
  OWNER="$(_gitowner)"
  echo "Pulling images with $MALCOLM_CONTAINER_RUNTIME from ghcr.io/$OWNER ($BRANCH) and tagging as ${VERSION}..."
  for IMG in $(_composeimages); do
    _PullAndTagGithubWorkflowBuild "$IMG"
  done
  echo "done"
}

function PullAndTagGithubWorkflowISOImages() {
  BRANCH="$(_gitbranch)"
  VERSION="$(_malcolmversion)"
  OWNER="$(_gitowner)"
  echo "Pulling ISO wrapper images with $MALCOLM_CONTAINER_RUNTIME from ghcr.io/$OWNER ($BRANCH) and tagging as $VERSION ..."
  for IMG in $(_isowrapperimages); do
    _PullAndTagGithubWorkflowBuild "$IMG" 2>/dev/null
  done
  echo "done"
}

################################################################################
# copy ghcr.io/$OWNER/$IMG:$BRANCH to ghcr.io/$RELEASE_OWNER/$IMG:$VERSION registry-to-registry,
#   keeping the multi-arch manifest list intact (e.g., copy ghcr.io/johndoe/malcolm/arkime:main
#   to ghcr.io/idaholab/malcolm/arkime:5.0.3). Nothing is pulled into the local image store.
#   Pushing a locally re-tagged image instead would replace the release tag with a single-arch image.
# You must already be logged in to ghcr.io with permission to push to $RELEASE_OWNER.
# Set MALCOLM_RELEASE_OWNER to push somewhere other than idaholab (e.g., to test against your own namespace).
RELEASE_OWNER="${MALCOLM_RELEASE_OWNER:-idaholab}"
RELEASE_PLATFORMS=(linux/amd64 linux/arm64)

function _copytool() {
  if docker buildx imagetools --help >/dev/null 2>&1; then
    echo imagetools
  elif type skopeo >/dev/null 2>&1; then
    echo skopeo
  fi
}

# print the platforms (os/arch) in a remote image's manifest list, one per line (nothing for a single-arch image)
function _remoteplatforms() {
  local SRC="$1"
  case "$(_copytool)" in
    imagetools) docker buildx imagetools inspect --raw "$SRC" ;;
    skopeo) skopeo inspect --raw "docker://$SRC" ;;
  esac 2>/dev/null | jq -r '.manifests[]? | select(.platform.os != "unknown") | "\(.platform.os)/\(.platform.architecture)"' 2>/dev/null
}

function _copyremoteimage() {
  local SRC="$1"
  local DST="$2"
  case "$(_copytool)" in
    imagetools) docker buildx imagetools create -t "$DST" "$SRC" ;;
    skopeo) skopeo copy --all --preserve-digests "docker://$SRC" "docker://$DST" ;;
    *) return 1 ;;
  esac
}

function _pushprereqs() {
  if [[ -z "$(_copytool)" ]]; then
    echo "Pushing images requires docker buildx (imagetools) or skopeo" >&2
    return 1
  fi
  if ! type jq >/dev/null 2>&1; then
    echo "Pushing images requires jq" >&2
    return 1
  fi
  return 0
}

function _confirmpush() {
  local DESC="$1"
  if [[ "$INTERACTIVE_SHELL" == "yes" ]]; then
    local CONFIRMATION
    read -p "Push $DESC to ghcr.io/$RELEASE_OWNER (overwriting existing tags) [y/N]? " CONFIRMATION
    [[ ${CONFIRMATION:-N} =~ ^[Yy] ]] || return 1
  fi
  return 0
}

# check that ghcr.io/$OWNER/$1:$BRANCH carries every platform in RELEASE_PLATFORMS
function _checkreleaseplatforms() {
  local SRC="ghcr.io/$(_gitowner)/$1:$(_gitbranch)"
  local PLATFORMS=( $(_remoteplatforms "$SRC") )
  local MISSING=()
  for PLATFORM in "${RELEASE_PLATFORMS[@]}"; do
    [[ " ${PLATFORMS[*]:-} " == *" $PLATFORM "* ]] || MISSING+=("$PLATFORM")
  done
  if (( ${#MISSING[@]} > 0 )); then
    echo "$SRC is missing ${MISSING[*]} (found: ${PLATFORMS[*]:-none})" >&2
    return 1
  fi
  return 0
}

function _PushGithubWorkflowBuild() {
  local SRC="ghcr.io/$(_gitowner)/$1:$(_gitbranch)"
  local DST="ghcr.io/$RELEASE_OWNER/$1:$(_malcolmversion)"
  echo "$SRC -> $DST"
  _copyremoteimage "$SRC" "$DST" >/dev/null
}

# $1 is a description, $2 is "require" to check RELEASE_PLATFORMS for every image before pushing any,
#   and the rest are the images (e.g., malcolm/arkime)
function _PushGithubWorkflowBuilds() {
  local DESC="$1"
  local REQUIRE="$2"
  shift 2
  _pushprereqs || return 1
  local FAILED=()
  if [[ "$REQUIRE" == "require" ]]; then
    echo "Checking ${RELEASE_PLATFORMS[*]} for $DESC..."
    for IMG in "$@"; do
      _checkreleaseplatforms "$IMG" || FAILED+=("$IMG")
    done
    if (( ${#FAILED[@]} > 0 )); then
      echo "Nothing was pushed; fix these first: ${FAILED[*]}" >&2
      return 1
    fi
  fi
  _confirmpush "$DESC" || return 1
  for IMG in "$@"; do
    _PushGithubWorkflowBuild "$IMG" || FAILED+=("$IMG")
  done
  if (( ${#FAILED[@]} > 0 )); then
    echo "Failed to push: ${FAILED[*]}" >&2
    return 1
  fi
  echo "done"
}

function PushGithubWorkflowImages() {
  _PushGithubWorkflowBuilds "Malcolm images from ghcr.io/$(_gitowner) ($(_gitbranch)) as $(_malcolmversion)" \
    require $(_composeimages)
}

function PushGithubWorkflowISOImages() {
  _PushGithubWorkflowBuilds "ISO wrapper images from ghcr.io/$(_gitowner) ($(_gitbranch)) as $(_malcolmversion)" \
    require $(_isowrapperimages)
}

################################################################################
# extract the ISO wrapped in the ghcr.io docker image to the current directory
# e.g., extract live.iso from ghcr.io/johndoe/malcolm/hedgehog:development
# and save locally as hedgehog-5.0.3.iso
function _ExtractISOFromGithubWorkflowBuild() {
  BRANCH="$(_gitbranch)"
  VERSION="$(_malcolmversion)"
  OWNER="$(_gitowner)"

  TOOL="$1"
  DEST_DIR="${2:-"$(pwd)"}"

  if [[ "$TOOL" == hedgehog-raspi-* ]]; then
    # e.g., hedgehog-raspi-4-trixie serves raspi_4_trixie.img.xz and raspi_4_trixie.log
    RASPI_FILE_BASE="raspi_$(echo "${TOOL#hedgehog-raspi-}" | tr '-' '_')"
    SRV_NAME="$TOOL-img-srv"
    IMG_FILE_REMOTE="$RASPI_FILE_BASE".img.xz
    LOG_FILE_REMOTE="$RASPI_FILE_BASE".log
    IMG_NAME="${3:-"hedgehog-${VERSION}_${RASPI_FILE_BASE}"}"
    IMG_FILE_LOCAL="$IMG_NAME".img.xz
    LOG_FILE_LOCAL="$IMG_NAME".log
  else
    SRV_NAME="$TOOL-iso-srv"
    IMG_FILE_REMOTE=live.iso
    IMG_NAME="${3:-"$TOOL-$VERSION"}"
    LOG_FILE_REMOTE="$IMG_NAME"-build.log
    IMG_FILE_LOCAL="$IMG_NAME".iso
    LOG_FILE_LOCAL="$IMG_NAME"-build.log
  fi

  $MALCOLM_CONTAINER_RUNTIME run --rm -d --name "$SRV_NAME" -p 127.0.0.1:8000:8000/tcp -e QEMU_START=false -e NOVNC_START=false \
      ghcr.io/"$OWNER"/malcolm/"$TOOL":"${BRANCH}" 2>/dev/null && \
    sleep 10 && \
    curl -sSL -o "$DEST_DIR"/"$IMG_FILE_LOCAL" http://localhost:8000/"$IMG_FILE_REMOTE" && \
    curl -sSL -o "$DEST_DIR"/"$LOG_FILE_LOCAL" http://localhost:8000/"$LOG_FILE_REMOTE"
  $MALCOLM_CONTAINER_RUNTIME stop "$SRV_NAME" 2>/dev/null
}

function ExtractISOsFromGithubWorkflowBuilds() {
  _ExtractISOFromGithubWorkflowBuild malcolm
  _ExtractISOFromGithubWorkflowBuild hedgehog
  for VARIANT in $(_raspivariants); do
    _ExtractISOFromGithubWorkflowBuild "hedgehog-raspi-$VARIANT"
  done
}

################################################################################
# extract the malcolm ISO wrapped in the ghcr.io docker image to a temp directory,
# then extract and load the docker images tarball from the ISO.
function ExtractAndLoadImagesFromGithubWorkflowBuildISO() {
  if ! type xorriso >/dev/null 2>&1 || ! type unsquashfs >/dev/null 2>&1 || ! type unxz >/dev/null 2>&1; then
    echo "Cannot extract ISO file without xorriso, unsquashfs, and unxz" >&2
  else
    mkdir -p "$WORKDIR"
    _ExtractISOFromGithubWorkflowBuild malcolm "$WORKDIR" malcolm
    pushd "$WORKDIR" >/dev/null 2>&1
    if [[ -e malcolm.iso ]]; then
      xorriso -osirrox on -indev malcolm.iso -extract /live/filesystem.squashfs filesystem.squashfs
      if [[ -e filesystem.squashfs ]]; then
        unsquashfs filesystem.squashfs -f malcolm_images.tar.xz
        if [[ -e squashfs-root/malcolm_images.tar.xz ]]; then
          unxz < squashfs-root/malcolm_images.tar.xz | $MALCOLM_CONTAINER_RUNTIME load
        else
          echo "Failed to images tarball" 2>&1
        fi
      else
        echo "Failed to extract squashfs file" 2>&1
      fi
    else
      echo "Failed to extract ISO file" 2>&1
    fi
    popd >/dev/null 2>&1
  fi
}

################################################################################
# use your GitHub personal access token (GITHUB_OAUTH_TOKEN) to issue a
# repository dispatch to build the Malcolm images from the GitHub workflows
function GithubTriggerPackagesBuild () {
  if [[ -n $GITHUB_OAUTH_TOKEN ]]; then
    REPO="$(_gitowner)/$(_gitreponame)"
    echo "Issuing repository_dispatch on $REPO"
    curl -sSL  -H "Authorization: token $GITHUB_OAUTH_TOKEN" -H "Accept: application/vnd.github.v3+json" \
      --data '{"event_type": "CLI trigger"}' \
      "https://api.github.com/repos/$REPO/dispatches"
  else
    echo "\$GITHUB_OAUTH_TOKEN not defined, see https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/creating-a-personal-access-token">&2
  fi
}

################################################################################
# "main"

trap "_cleanup" EXIT

# force-navigate to Malcolm base directory (parent of scripts/ directory)
pushd "$SCRIPT_PATH/.." >/dev/null 2>&1

# get a list of all the "public" functions (not starting with _)
FUNCTIONS=($(declare -F | awk '{print $NF}' | sort -f | grep -Ev "^_"))

# present the menu to our customer and get their selection
printf "%s\t%s\n" "0" "pull and extract everything"
for i in "${!FUNCTIONS[@]}"; do
  ((IPLUS=i+1))
  printf "%s\t%s\n" "$IPLUS" "${FUNCTIONS[$i]}"
done
echo -n "Operation:"
[[ -n "${1-}" ]] && USER_FUNCTION_IDX="$1" || read USER_FUNCTION_IDX

if (( $USER_FUNCTION_IDX == 0 )); then
  PullAndTagGithubWorkflowISOImages
  ExtractAndLoadImagesFromGithubWorkflowBuildISO
  ExtractISOsFromGithubWorkflowBuilds
  PullAndTagGithubWorkflowImages

elif (( $USER_FUNCTION_IDX > 0 )) && (( $USER_FUNCTION_IDX <= "${#FUNCTIONS[@]}" )); then
  # execute one function, à la carte
  USER_FUNCTION="${FUNCTIONS[((USER_FUNCTION_IDX-1))]}"
  echo $USER_FUNCTION
  $USER_FUNCTION

else
  # some people just want to watch the world burn
  echo "Invalid operation selected"
  exit 1;
fi

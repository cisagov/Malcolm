#!/bin/bash

unset SSH_AUTH_SOCK
unset FORCE_PROVISION
DOCKER_IMAGES_TGZ=""
IMAGE_NAME=malcolm

# base box for the build VM; -b overrides, otherwise an inherited
# MALCOLM_BUILD_VAGRANT_BOX wins, otherwise the Vagrantfile default is used
VAGRANT_BOX="${MALCOLM_BUILD_VAGRANT_BOX:-}"
VAGRANT_BOX_VERSION="${MALCOLM_BUILD_VAGRANT_BOX_VERSION:-}"
VAGRANT_DISK_SIZE_GB="${MALCOLM_BUILD_VAGRANT_DISK_SIZE_GB:-}"

function usage() {
  cat >&2 <<EOF
Usage: $(basename "${BASH_SOURCE[0]}") [options]

  -b <box>      vagrant base box for the build VM (e.g. bento/debian-13)
  -V <version>  version of the base box (default: latest)
  -s <GB>       grow the build VM primary disk to this many GB (default: 64,
                0 to leave the box's disk alone)
  -d <file>     docker images .tar.gz to bake into the ISO
  -i <name>     image name (default: malcolm)
  -f            destroy any existing build VM first to force provisioning

Both -b and -s only take effect on a newly created VM, so combine them with -f
if a build VM already exists.

Resizing the disk with the virtualbox provider needs the vagrant-disksize
plugin: vagrant plugin install vagrant-disksize
EOF
}

while getopts fd:i:b:V:s:h opts; do
   case ${opts} in
      d) DOCKER_IMAGES_TGZ=${OPTARG} ;;
      i) IMAGE_NAME=${OPTARG} ;;
      b) VAGRANT_BOX=${OPTARG} ;;
      V) VAGRANT_BOX_VERSION=${OPTARG} ;;
      s) VAGRANT_DISK_SIZE_GB=${OPTARG} ;;
      f) FORCE_PROVISION=0 ;;
      h) usage; exit 0 ;;
      *) usage; exit 1 ;;
   esac
done

if [[ -n $VAGRANT_DISK_SIZE_GB ]] && ! [[ $VAGRANT_DISK_SIZE_GB =~ ^[0-9]+$ ]]; then
  echo "Disk size must be a whole number of GB, got \"$VAGRANT_DISK_SIZE_GB\"" >&2
  exit 1
fi

# the Vagrantfile picks these up
if [[ -n $VAGRANT_BOX ]]; then
  export MALCOLM_BUILD_VAGRANT_BOX="$VAGRANT_BOX"
fi
if [[ -n $VAGRANT_BOX_VERSION ]]; then
  export MALCOLM_BUILD_VAGRANT_BOX_VERSION="$VAGRANT_BOX_VERSION"
fi
if [[ -n $VAGRANT_DISK_SIZE_GB ]]; then
  export MALCOLM_BUILD_VAGRANT_DISK_SIZE_GB="$VAGRANT_DISK_SIZE_GB"
fi

SCRIPT_PATH="$( cd -P "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

function vm_state() {
  vagrant status --machine-readable | grep ",state," | egrep -o '([a-z_]*)$'
}

function vm_is_running() {
  STATE="$(vm_state)"
  if [[ "$STATE" == "running" ]] ; then
    return 0
  else
    return 1
  fi
}

function vm_execute() {
  echo "Running $1" >&2
  vagrant ssh --no-tty --command "$1"
}

function cleanup_shared {
  rm -rf "$SCRIPT_PATH"/shared
}

pushd "$SCRIPT_PATH"/vagrant

# for log messages, fall back to the default baked into the Vagrantfile
if [[ -z $VAGRANT_BOX ]]; then
  VAGRANT_BOX="$(grep -E "^VAGRANT_BOX[[:space:]]*=" Vagrantfile | head -n 1 | sed -e "s/.*,[[:space:]]*['\"]\([^'\"]*\)['\"].*/\1/")"
fi
VM_NAME="${VAGRANT_BOX:-vagrant-malcolm-build}"
echo "Using base box $VM_NAME${VAGRANT_BOX_VERSION:+ (version $VAGRANT_BOX_VERSION)}" >&2

# the virtualbox provider cannot resize a disk without this plugin, and would
# otherwise silently build on a too-small disk
if [[ -n $VAGRANT_DISK_SIZE_GB ]] && [[ $VAGRANT_DISK_SIZE_GB -gt 0 ]]; then
  echo "Primary disk will be grown to ${VAGRANT_DISK_SIZE_GB}GB" >&2
  if [[ "${VAGRANT_DEFAULT_PROVIDER:-}" == "virtualbox" ]] && \
     ! vagrant plugin list 2>/dev/null | grep -q vagrant-disksize; then
    echo "WARNING: the vagrant-disksize plugin is not installed, so the virtualbox" >&2
    echo "         provider will ignore the requested disk size. Install it with:" >&2
    echo "           vagrant plugin install vagrant-disksize" >&2
  fi
fi

if [[ -n $FORCE_PROVISION ]]; then
  echo "Destroying build machine to force provisioning..." >&2
  vagrant destroy -f
  sleep 1
fi

# make sure the VM is up and running, or start it otherwise
if ! vm_is_running; then
  echo "Starting build machine..." >&2
  vagrant up
  NEED_SHUTDOWN=true
  sleep 1
fi
until vm_is_running; do
  echo "Waiting for $VM_NAME..." >&2
  sleep 1
done
echo "$VM_NAME is running!" >&2

# make sure we can connect via SSH
echo "Checking SSH availability..." >&2
until vm_execute 'sudo whoami' | grep -q "root" ; do
  echo "Waiting for SSH availability..." >&2
  sleep 1
done
echo "SSH available." >&2

# pass a few things across to the vagrant environment in a "shared" directory (and clean it up when done)
cleanup_shared
trap cleanup_shared EXIT
mkdir -p "$SCRIPT_PATH"/shared
(
  umask 077
  echo "VCS_REVISION=$( git rev-parse --short HEAD 2>/dev/null || echo main )" >> "$SCRIPT_PATH"/shared/environment.chroot
)

if [[ -r "$DOCKER_IMAGES_TGZ" ]]; then
  DOCKER_IMAGES_LOCAL="$SCRIPT_PATH/../$(basename "$DOCKER_IMAGES_TGZ")"
  DOCKER_IMAGES_TGZ_REMOTE="/malcolm-build/$(basename "$DOCKER_IMAGES_TGZ")"
  cp -v "$DOCKER_IMAGES_TGZ" "$DOCKER_IMAGES_LOCAL"
else
  DOCKER_IMAGES_LOCAL=""
  DOCKER_IMAGES_TGZ_REMOTE=""
fi

# send source code to VM
vagrant rsync

# build ISO
vm_execute "sudo bash -c \"whoami && cd /malcolm-build/malcolm-iso && pwd && ./build.sh -i $IMAGE_NAME -d \\\"$DOCKER_IMAGES_TGZ_REMOTE\\\"\""

# retrieve build artifacts from VM
BUILD_ARTIFACTS="/malcolm-build/malcolm-iso/"${IMAGE_NAME}"-*.*"
eval "$(vagrant ssh-config | awk '
/HostName/ {host=$2}
/Port/ {port=$2}
/User / {user=$2}
/IdentityFile/ {key=$2}
END {
    printf("V_HOST=%s\nV_PORT=%s\nV_USER=%s\nV_KEY=%s\n", host, port, user, key)
}')"
RSYNC_CMD=(
    rsync -av
    -e "ssh -p $V_PORT -i $V_KEY -o IdentityAgent=none -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    "$V_USER@$V_HOST:$BUILD_ARTIFACTS"
    "$SCRIPT_PATH"
)
"${RSYNC_CMD[@]}"

if [[ -n $NEED_SHUTDOWN ]]; then
  echo "Shutting down $VM_NAME..." >&2
  vagrant halt
  sleep 1
  while vm_is_running; do
    echo "Waiting for $VM_NAME to shutdown..." >&2
    sleep 1
  done
  echo "$VM_NAME is stopped." >&2
fi

[[ -r "$DOCKER_IMAGES_LOCAL" ]] && rm -vf "$DOCKER_IMAGES_LOCAL"

popd

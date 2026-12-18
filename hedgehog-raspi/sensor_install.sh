#!/bin/bash -e
# This script is copied into a chroot'd environment
# Paths will be absolute and will reflect the path on the RPI Sensor

PATH='/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin'
umask 0022

if [ "$(id -u)" != "0" ]; then
   echo "This script must be run as root" 1>&2
   exit 1
fi

set -eo pipefail

IMAGE_NAME=hedgehog
IMAGE_PUBLISHER=idaholab
IMAGE_VERSION=1.0.0

SENSOR_USER=sensor
SENSOR_GROUP=sensor
SENSOR_HOME=/home/$SENSOR_USER

# Determine number of proc cores available
# Use caution messing with this value; build process may trigger OOM and fail!!
PROC_CNT=$(nproc)
ARCH="$(dpkg --print-architecture)"
export DEBIAN_FRONTEND=noninteractive

RUN_PATH="(pwd)"
DEBS_DIR="${HOME}/debs"
DEPS_DIR='/opt/deps'
SHARED_DIR='/opt/buildshared'
MALCOLM_SRC='/opt/Malcolm'
WORK_DIR="$(mktemp -d -p "$HOME" -t hedgehog-XXXXXX)"

# Build time dependencies for htpdate
BUILD_DEPS='build-essential libssl-dev checkinstall bsdextrautils'

################################
######### Functions ############
################################

build_htpdate() {

    # Htpdate in Debian repos doesn't compile https functionality
    htpdate_url='https://github.com/twekkel/htpdate'
    # pinned version and SHA-256, shared with the ISO build
    . "$MALCOLM_SRC/malcolm-iso/htpdate/htpdate.env"
    htpdate_vers="$HTPDATE_VERSION"
    htpdate_release=1

    apt-get update
    apt-get install $BUILD_DEPS -y --no-install-suggests

    mkdir -p "${WORK_DIR}"/htpdate && cd "$_"
    curl -fsSL -o "${WORK_DIR}/htpdate.tar.gz" "https://codeload.github.com/twekkel/htpdate/tar.gz/refs/tags/v${htpdate_vers}"
    echo "${HTPDATE_SHA256}  ${WORK_DIR}/htpdate.tar.gz" | sha256sum -c -
    tar xzf "${WORK_DIR}/htpdate.tar.gz" --strip-components=1

    sed -i '/.*man8.*/d' Makefile
    rm -f scripts/*

    make https

    checkinstall \
      -y -D \
      --nodoc \
      --strip=yes \
      --stripso=yes \
      --install=no \
      --fstrans=yes \
      --exclude=/usr/bin/install,/bin/install \
      --pkgname=htpdate \
      --pkgversion=$htpdate_vers \
      --pkgarch="$ARCH" \
      --pkgsource="$htpdate_url" \
      --pkgrelease="$htpdate_release" \
      --pakdir "$DEBS_DIR"

    cd "${WORK_DIR}"

    dpkg-deb -c "${DEBS_DIR}/htpdate_${htpdate_vers}-${htpdate_release}_${ARCH}.deb"

    dpkg -i "${DEBS_DIR}/htpdate_${htpdate_vers}-${htpdate_release}_${ARCH}.deb"
}

clean_up() {
    set +e

    # Do not remain inside WORK_DIR while deleting it.
    cd /

    # Remove network interface files left by installation
    rm -f /etc/network/interfaces.d/*

    # Remove this script and any debugging files
    # Comment this out in order to troubleshoot the build process in a chroot
    # Build process writes to /root/sensor_install_debug by default
    rm -f /root/sensor_install*

    # Remove extra installation files
    rm -rf $WORK_DIR \
           $SHARED_DIR \
           $MALCOLM_SRC \
           /opt/deps \
           /opt/hooks \
           /opt/patches \
           /opt/requirements.txt \
           /root/.bash_history \
           /root/.wget-hsts \
           /root/.cache \
           /root/.local/share/gem \
           /root/.npm \
           "${DEBS_DIR}" \
           /tmp/*
    find /var/log/ -type f -print0 2>/dev/null | \
        xargs -0 -r -I XXX bash -c "file 'XXX' | grep -q text && > 'XXX'"

    set -e

    # Remove unnecessary build components
    apt-get remove $BUILD_DEPS -y
    apt-get autoremove -y
    apt-get clean

    # Ensure locale and console are setup correctly
    locale-gen en_US.UTF-8 en.UTF-8
    update-locale LANG=en_US.UTF-8 LANGUAGE=en.UTF-8
    sed -i -e 's/CHARMAP=.*/CHARMAP="UTF-8"/' -e 's/CODESET=.*/CODESET="Lat15"/' /etc/default/console-setup
    dpkg-reconfigure console-setup
}

create_user() {
    # default password (must be changed on first login, see chage below)
    local pass='Hedgehog_Linux'
    # create sensor user's group
    groupadd "$SENSOR_GROUP"
    # create sensor user, and add to netdev and sudo group
    useradd -m -g "$SENSOR_GROUP" -G sudo,netdev,plugdev,video -u 1000 -s /bin/bash -d "$SENSOR_HOME" "$SENSOR_USER"
    # set default password
    echo "${SENSOR_USER}:${pass}" | chpasswd --crypt-method YESCRYPT
    # force password change on first login
    chage -d 0 "$SENSOR_USER"
    # disable direct root password login
    passwd -d root
    passwd -l root
}

install_deps() {
    local deps=''

    rm -f "${DEPS_DIR}/"{desktopmanager,live,virtualguest}.list.chroot
    rm -f "${DEPS_DIR}/grub.list.binary"

    local file
    for file in "${DEPS_DIR}/"*.chroot; do
        sed -i '$a\' "$file"
        deps+="$(tr '\n' ' ' < "$file")"
    done
    deps+=' fake-hwclock'

    # Remove packages not relevant to Raspberry Pi images.
    # rar is excluded because Debian does not provide an ARM package.
    # htpdate is excluded because the repository version does not support HTTPS.
    # aide is excluded because the same hardening requirements are not applied.
    # python3-tk and python3-pil(.imagetk) are excluded because the installer's GUI isn't used on a
    #   sensor; without them the installer uses its dialog or terminal interface (see also
    #   sensor_pip_requirements).
    local -a excluded_deps=(
        aide aide-common efibootmgr fonts-dejavu fuseext2 fusefat fuseiso gdb
        gparted gdebi google-perftools gvfs gvfs-daemons gvfs-fuse
        ghostscript ghostscript-x hfsplus hfsprogs htpdate libgtk2.0-bin
        menu pmount rar ssh-askpass udisks2 upower user-setup xbitmaps
        zenity zenity-common libsmbclient samba-common samba-common-bin
        samba-dsdb-modules samba-libs smbclient
        python3-pil python3-pil.imagetk python3-tk
    )

    local -A excluded=()
    local -A seen=()
    local package

    for package in "${excluded_deps[@]}"; do
        excluded["$package"]=1
    done

    local -a filtered_deps=()
    for package in $deps; do
        if [[ ! -v "excluded[$package]" && ! -v "seen[$package]" ]]; then
            filtered_deps+=("$package")
            seen["$package"]=1
        fi
    done

    apt-get update

    # Hedgehog configuration files are copied into the environment before
    # this runs; preserve those files by default.
    apt-get \
        -o Dpkg::Options::="--force-confold" \
        install \
        -q \
        -y \
        --no-install-suggests \
        "${filtered_deps[@]}"

    apt-get clean

    if dpkg -s docker-ce >/dev/null 2>&1; then
        usermod -a -G docker "$SENSOR_USER"
    fi
}

# The Malcolm tree must have what the installer and control.py need. The appliance packager lists
#   some of its files with git (the installer's among them) and carries on when that fails, so a
#   problem there would otherwise leave them out of the image without stopping the build.
check_malcolm_tree() {
    local malcolm_dir="$1"
    local required
    local -a missing=()
    for required in \
        docker-compose.yml \
        scripts/control.py \
        scripts/install.py \
        scripts/installer/__init__.py \
        scripts/malcolm_auth.py \
        scripts/malcolm_common.py \
        scripts/malcolm_constants.py \
        scripts/malcolm_utils.py; do
        [[ -e "$malcolm_dir/$required" ]] || missing+=("$required")
    done
    if (( ${#missing[@]} > 0 )); then
        echo "The Malcolm tree in $malcolm_dir is missing ${missing[*]} (see the appliance packager's output above)" >&2
        return 1
    fi
}

install_files() {

    cp -r "$MALCOLM_SRC/malcolm-iso/config/requirements.txt" "/opt/requirements.txt"
    cp -r "$MALCOLM_SRC/shared/bin/"* "/usr/local/bin"
    mkdir -p /usr/local/share
    cp "$MALCOLM_SRC/shared/pins/binaries.sha256" /usr/local/share/
    cp "$MALCOLM_SRC/scripts/malcolm_utils.py" "/usr/local/bin/"
    cp "$MALCOLM_SRC/scripts/malcolm_constants.py" "/usr/local/bin/"
    cp "$MALCOLM_SRC/malcolm-iso/config/archives/fluentbit.list.chroot" "/etc/apt/sources.list.d/fluentbit.list"
    cp "$MALCOLM_SRC/malcolm-iso/config/archives/fluentbit.key.chroot" "/etc/apt/keyrings/"
    cp "$MALCOLM_SRC/malcolm-iso/config/archives/docker.list.chroot" "/etc/apt/sources.list.d/docker.list"
    cp "$MALCOLM_SRC/malcolm-iso/config/archives/docker.key.chroot" "/etc/apt/keyrings/"
    cp -r "$MALCOLM_SRC/malcolm-iso/config/includes.chroot/"* "/"
    rm -r "/etc/live"
    cp -r "$MALCOLM_SRC/malcolm-iso/config/hooks/normal/"* "/opt/hooks/"
    cp -r "$MALCOLM_SRC/malcolm-iso/config/package-lists/"* "/opt/deps/"

    pushd "$SENSOR_HOME" >/dev/null 2>&1
    mkdir -p Malcolm .malcolm-install
    pushd .malcolm-install >/dev/null 2>&1
    # (its output goes to the build log, /root/sensor_install_debug, along with the rest)
    echo 'N' | bash "$MALCOLM_SRC/scripts/malcolm_appliance_packager.sh"
    tar xzf ./malcolm_*.tar.gz -C "$SENSOR_HOME"/Malcolm --strip-components 2
    check_malcolm_tree "$SENSOR_HOME/Malcolm" || exit 1
    popd >/dev/null 2>&1
    rm -rf .malcolm-install
    popd >/dev/null 2>&1

    # Setup OS information
    sensor_ver_file="$SENSOR_HOME/Malcolm/.os-info"

    # mark as first run
    touch "$SENSOR_HOME"/Malcolm/firstrun

    if [[ -f "$SHARED_DIR/version.txt" ]]; then
      SHARED_IMAGE_VERSION="$(cat "$SHARED_DIR/version.txt" | head -n 1)"
      [[ -n $SHARED_IMAGE_VERSION ]] && IMAGE_VERSION="$SHARED_IMAGE_VERSION"
    fi

    if [[ -f "$SHARED_DIR/docker_images.txt" ]]; then
      DOCKER_IMAGES_TXZ="$(cat "$SHARED_DIR/docker_images.txt" | head -n 1)"
      if [[ -r "$SHARED_DIR/$DOCKER_IMAGES_TXZ" ]]; then
        mv "$SHARED_DIR/$DOCKER_IMAGES_TXZ" /malcolm_images.tar.xz
        chown root:root /malcolm_images.tar.xz
      fi
    fi

    echo "BUILD_ID=\"$(date +\'%Y-%m-%d\')-${IMAGE_VERSION}\""   > "$sensor_ver_file"
    echo "VARIANT=\"Hedgehog Linux (Minihog Sensor) v${IMAGE_VERSION}\"" >> "$sensor_ver_file"
    echo "VARIANT_ID=\"hedgehog\"" >> "$sensor_ver_file"
    echo "ID_LIKE=\"debian\"" >> "$sensor_ver_file"
    echo "HOME_URL=\"https://${IMAGE_PUBLISHER}.github.io/Malcolm\"" >> "$sensor_ver_file"
    echo "DOCUMENTATION_URL=\"https://${IMAGE_PUBLISHER}.github.io/Malcolm/docs/hedgehog.html\"" >> "$sensor_ver_file"
    echo "SUPPORT_URL=\"https://github.com/${IMAGE_PUBLISHER}\"" >> "$sensor_ver_file"
    echo "BUG_REPORT_URL=\"https://github.com/cisagov/malcolm/issues\"" >> "$sensor_ver_file"

    chown -R "$SENSOR_USER:$SENSOR_GROUP" "$SENSOR_HOME/Malcolm"

    # Prepare Fluentbit and Beats repo GPG keys
    local apt_lists='/etc/apt/sources.list.d'
    local apt_keys='/etc/apt/keyrings'
    local fluentbit_key="${apt_keys}/fluentbit.gpg"
    local docker_key="${apt_keys}/docker.gpg"

    gpg --dearmor --batch --yes -o "$fluentbit_key" "${apt_keys}/fluentbit.key.chroot"
    gpg --dearmor --batch --yes -o "$docker_key" "${apt_keys}/docker.key.chroot"

    rm "${apt_keys}/fluentbit.key.chroot"
    rm "${apt_keys}/docker.key.chroot"

    sed -i -e "s|deb |deb [signed-by=${fluentbit_key}] |" "${apt_lists}/fluentbit.list"
    sed -i -e "s|deb |deb [signed-by=${docker_key}] |" "${apt_lists}/docker.list"

    # Prepare debs directory for other packages
    mkdir -p "${DEBS_DIR}"

    # Set kernel parameters
    echo 'systemd.unified_cgroup_hierarchy=1 cgroup_enable=memory swapaccount=1 cgroup.memory=nokmem random.trust_cpu=on usbcore.autosuspend=-1 preempt=voluntary ipv6.disable=1' > /etc/default/raspi-extra-cmdline

    # Add RPI hostname to /etc/hosts
    echo "127.0.1.1 $(head -n 1 /etc/hostname)" >> /etc/hosts
}

# The pip requirements for the image: the ISO's (the file given), less the installer GUI's own
#   packages, since the GUI isn't used on a sensor (see install_deps's excluded_deps).
sensor_pip_requirements() {
    local requirements="$1"
    local line name
    while IFS= read -r line || [[ -n "$line" ]]; do
        # the package's name: up to the first character that can't be in one (==, >=, ;, ...)
        name="${line%%[^A-Za-z0-9._-]*}"
        case "${name,,}" in
            customtkinter|darkdetect) ;;
            *) printf '%s\n' "$line" ;;
        esac
    done <"$requirements"
}

install_hooks() {

    set -e

    local hooks_dir='/opt/hooks'

    rm -f "${hooks_dir}"/*login.hook.chroot
    rm -f "${hooks_dir}"/*stig-scripts.hook.chroot

    # create hooks for installing Python packages
    HOOK_COUNTER=168
    if [ -f "/opt/requirements.txt" ]; then
      echo "#!/bin/sh" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      echo "export LC_ALL=C.UTF-8" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      echo "export LANG=C.UTF-8" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      echo "PYTHONDONTWRITEBYTECODE=1" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      echo "PYTHONUNBUFFERED=1" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      echo -n "python3 -m pip install --ignore-installed --break-system-packages --no-compile --no-cache-dir --force-reinstall --upgrade" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      while read LINE; do
        echo -n -e " \\\\\n  $LINE" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      done < <(sensor_pip_requirements "/opt/requirements.txt")
      echo "" >> ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
      chmod +x ${hooks_dir}/0${HOOK_COUNTER}-pip-sensor-$SUBDIR-installs.hook.chroot
    fi

    for file in ${hooks_dir}/*.hook.chroot; do
        /bin/bash "$file"
    done

}

################################
########## Main ################
################################

# Mount virtual filesystems for the sensor installation phase. These are
# intentionally separate from the temporary mounts around vmdb2's initial
# apt step in raspi_master.yaml.
mount -t proc /proc /proc
mount -t devtmpfs /dev /dev
mount -t devpts /dev/pts /dev/pts
mount -t sysfs /sys /sys
mount -t tmpfs /run /run

[[ -f "$SHARED_DIR/environment.chroot" ]] && \
  . "$SHARED_DIR/environment.chroot"

build_htpdate
create_user
install_files
install_deps
install_hooks
clean_up

exit 0

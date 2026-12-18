FROM ghcr.io/mmguero/qemu-live-iso:latest@sha256:bd12c49a35f7101e3ed62eba9aa77ffcb6ff5c6c341069a1f655d89404e9495c

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

LABEL maintainer="malcolm@inl.gov"
LABEL org.opencontainers.image.authors='malcolm@inl.gov'
LABEL org.opencontainers.image.url='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.documentation='https://idaholab.github.io/Malcolm/docs/hedgehog-raspi-build.html'
LABEL org.opencontainers.image.source='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.vendor='Idaho National Laboratory'
ARG IMAGE_NAME=hedgehog-raspi
LABEL org.opencontainers.image.title="ghcr.io/idaholab/malcolm/${IMAGE_NAME}"
LABEL org.opencontainers.image.description='Hedgehog Linux network sensor Raspberry Pi image wrapped in a Docker image'

ARG QEMU_CPU=4
ARG QEMU_RAM=4096
ENV QEMU_CPU $QEMU_CPU
ENV QEMU_RAM $QEMU_RAM

# just using the base to serve the .img for download, not actually run it in qemu,
#   so the image works the same whichever platform (amd64 or arm64) it was built for
ENV NOVNC_START false
ENV QEMU_RESTART false
ENV QEMU_START false

ADD --checksum=sha256:b1d94443c94669edeb65089043f3cc1c43c1903270cfe09acdec5f57ddafcdba --chown=${DEFAULT_UID}:${DEFAULT_GID} https://raw.githubusercontent.com/idaholab/Malcolm/main/docs/images/hedgehog/logo/favicon.ico /image/favicon.ico
# raspi-build-push.yml checks that the .img.xz exists before building (no RUN here, so the
#   image builds for either platform without emulation)
ADD --chown=${DEFAULT_UID}:${DEFAULT_GID} raspi_*.* /image/

# The ISO in this image is amd64, but the image itself is published for both amd64 and arm64.
#   The base image's QEMU only emulates the host's own architecture, so the arm64 image
#   serves the ISO for download without trying to boot it (see the final-arm64 stage).
ARG TARGETARCH

FROM ghcr.io/mmguero/qemu-live-iso:latest@sha256:bd12c49a35f7101e3ed62eba9aa77ffcb6ff5c6c341069a1f655d89404e9495c AS base

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

ARG QEMU_CPU=4
ARG QEMU_RAM=4096
ARG IMAGE_NAME=malcolm
ENV QEMU_CPU $QEMU_CPU
ENV QEMU_RAM $QEMU_RAM
ENV IMAGE_NAME $IMAGE_NAME

LABEL maintainer="malcolm@inl.gov"
LABEL org.opencontainers.image.authors='malcolm@inl.gov'
LABEL org.opencontainers.image.url='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.documentation='https://github.com/idaholab/Malcolm/blob/main/README.md'
LABEL org.opencontainers.image.source='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.vendor='Idaho National Laboratory'
LABEL org.opencontainers.image.title="ghcr.io/idaholab/malcolm/${IMAGE_NAME}"
LABEL org.opencontainers.image.description="Malcolm network traffic analysis tool suite ISO (${IMAGE_NAME} flavor) in qemu"

ADD --checksum=sha256:cccc06ae4a8db2b22ed7951e62d82bcc7284a6d0e9ae35a919b1e20e6082454a --chown=${DEFAULT_UID}:${DEFAULT_GID} https://raw.githubusercontent.com/idaholab/Malcolm/main/docs/images/icon/favicon.ico /image/favicon.ico
ADD --chown=${DEFAULT_UID}:${DEFAULT_GID} ${IMAGE_NAME}-*.log /image/
ADD --chown=${DEFAULT_UID}:${DEFAULT_GID} ${IMAGE_NAME}-*.iso /image/live.iso

FROM base AS final-amd64

FROM base AS final-arm64
ENV NOVNC_START false
ENV QEMU_RESTART false
ENV QEMU_START false

FROM final-${TARGETARCH}

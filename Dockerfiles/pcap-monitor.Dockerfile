FROM debian:13-slim

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.
LABEL maintainer="malcolm@inl.gov"
LABEL org.opencontainers.image.authors='malcolm@inl.gov'
LABEL org.opencontainers.image.url='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.documentation='https://github.com/idaholab/Malcolm/blob/main/README.md'
LABEL org.opencontainers.image.source='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.vendor='Idaho National Laboratory'
LABEL org.opencontainers.image.title='ghcr.io/idaholab/malcolm/pcap-monitor'
LABEL org.opencontainers.image.description='Malcolm container watching for captured or uploaded artifacts to be processed'

ARG DEFAULT_UID=1000
ARG DEFAULT_GID=1000
ENV DEFAULT_UID=$DEFAULT_UID
ENV DEFAULT_GID=$DEFAULT_GID
ENV PUSER="watcher"
ENV PGROUP="watcher"
# not dropping privileges globally: supervisord will take care of it
# on a case-by-case basis so that one script (watch-pcap-uploads-folder.sh)
# can chown uploaded files
ENV PUSER_PRIV_DROP=false
USER root

ENV DEBIAN_FRONTEND=noninteractive
ENV TERM=xterm
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

ARG PCAP_PATH=/pcap
ARG PCAP_PATH_UPLOAD_SUBDIR=upload
ARG PCAP_PATH_PROCESSED_SUBDIR=processed
ARG PCAP_PIPELINE_VERBOSITY=""
ARG PCAP_PIPELINE_IGNORE_PREEXISTING=false
ARG PCAP_PIPELINE_POLLING=false
ARG PCAP_PIPELINE_POLLING_ASSUME_CLOSED_SEC=10
ARG PCAP_NODE_NAME=malcolm
ARG WATCHER_UPLOAD=true
ARG WATCHER_PUBLISH=true
ARG ZEEK_PATH=/zeek
ARG ZEEK_PATH_UPLOAD_SUBDIR=upload

ENV PCAP_PATH=$PCAP_PATH
ENV PCAP_PATH_UPLOAD_SUBDIR=$PCAP_PATH_UPLOAD_SUBDIR
ENV PCAP_PATH_PROCESSED_SUBDIR=$PCAP_PATH_PROCESSED_SUBDIR
ENV PCAP_PIPELINE_VERBOSITY=$PCAP_PIPELINE_VERBOSITY
ENV PCAP_PIPELINE_IGNORE_PREEXISTING=$PCAP_PIPELINE_IGNORE_PREEXISTING
ENV PCAP_PIPELINE_POLLING=$PCAP_PIPELINE_POLLING
ENV PCAP_PIPELINE_POLLING_ASSUME_CLOSED_SEC=$PCAP_PIPELINE_POLLING_ASSUME_CLOSED_SEC
ENV PCAP_NODE_NAME=$PCAP_NODE_NAME
ENV WATCHER_UPLOAD=$WATCHER_UPLOAD
ENV WATCHER_PUBLISH=$WATCHER_PUBLISH
ENV ZEEK_PATH=$ZEEK_PATH
ENV ZEEK_PATH_UPLOAD_SUBDIR=$ZEEK_PATH_UPLOAD_SUBDIR

ADD --chmod=644 pcap-monitor/requirements.txt /usr/local/src/requirements.txt

ENV JQ_VERSION="1.8.2"
ENV JQ_URL="https://github.com/jqlang/jq/releases/download/jq-${JQ_VERSION}/jq-linux-"

RUN --mount=type=bind,source=shared/bin/install-verified-binary.sh,target=/usr/local/share/install-verified-binary.sh,ro \
    --mount=type=bind,source=shared/pins/binaries.sha256,target=/usr/local/share/binaries.sha256,ro \
    apt-get -q update && \
    apt-get install --no-install-recommends -y -q \
      ca-certificates \
      curl \
      git \
      file \
      inotify-tools \
      libzmq5 \
      procps \
      psmisc \
      python3-pip \
      python3-setuptools \
      python3-wheel \
      rsync \
      tini \
      vim-tiny && \
    python3 -m pip install --break-system-packages --no-compile --no-cache-dir -r /usr/local/src/requirements.txt && \
    sh /usr/local/share/install-verified-binary.sh /usr/local/bin/jq "${JQ_URL}{arch}" "jq_${JQ_VERSION}_linux_{arch}" && \
    apt-get -y -q --allow-downgrades --allow-remove-essential --allow-change-held-packages --purge remove curl git && \
        apt-get -y -q --allow-downgrades --allow-remove-essential --allow-change-held-packages autoremove && \
        apt-get clean && \
        rm -rf /var/lib/apt/lists/* /tmp/* /var/tmp/* && \
    groupadd --gid ${DEFAULT_GID} ${PGROUP} && \
      useradd -M --uid ${DEFAULT_UID} --gid ${DEFAULT_GID} ${PUSER}

# make certifi use the system store (populated from /var/local/ca-trust on startup)
RUN CERTIFI_PEM="$(python3 -c 'import certifi; print(certifi.where())')" && \
    ln -sf /etc/ssl/certs/ca-certificates.crt "$CERTIFI_PEM"

ADD --chmod=644 pcap-monitor/supervisord.conf /etc/supervisord.conf
ADD --chmod=644 scripts/malcolm_utils.py /usr/local/bin/
ADD --chmod=644 scripts/malcolm_constants.py /usr/local/bin/
ADD --chmod=644 shared/bin/pcap_utils.py /usr/local/bin/
ADD --chmod=644 shared/bin/upload_file_ops.py /usr/local/bin/
ADD --chmod=644 shared/bin/watch_common.py /usr/local/bin/
ADD --chmod=755 shared/bin/docker-uid-gid-setup.sh /usr/local/bin/
ADD --chmod=755 shared/bin/pcap_watcher.py /usr/local/bin/
ADD --chmod=755 shared/bin/service_check_passthrough.sh /usr/local/bin/
ADD --chmod=755 container-health-scripts/pcap-monitor.sh /usr/local/bin/container_health.sh
COPY --from=ghcr.io/mmguero-dev/gostatic:latest@sha256:cba944f026b430ba5db45f563b32b0ad849703ae5996d3a30ce5deffd1ef9112 --chmod=755 /goStatic /usr/bin/goStatic
ADD pcap-monitor/scripts /usr/local/bin

EXPOSE 30441

ENTRYPOINT ["/usr/bin/tini", \
            "--", \
            "/usr/local/bin/docker-uid-gid-setup.sh", \
            "/usr/local/bin/service_check_passthrough.sh", \
            "-s", "pcap-monitor"]

CMD ["/usr/local/bin/supervisord", "-c", "/etc/supervisord.conf", "-u", "root", "-n"]


# to be populated at build-time:
ARG BUILD_DATE
ARG MALCOLM_VERSION
ARG VCS_REVISION
ENV BUILD_DATE=$BUILD_DATE
ENV MALCOLM_VERSION=$MALCOLM_VERSION
ENV VCS_REVISION=$VCS_REVISION

LABEL org.opencontainers.image.created=$BUILD_DATE
LABEL org.opencontainers.image.version=$MALCOLM_VERSION
LABEL org.opencontainers.image.revision=$VCS_REVISION

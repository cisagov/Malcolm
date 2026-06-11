# dashboards-plugins.Dockerfile
#
# Drop-in replacement for dashboards.Dockerfile that compiles and installs
# the smart-reports OSD plugin before producing the final image.
#
# Plugin source expected at (relative to Malcolm repo root):
#   dashboards/plugins/smart-reports/       — OSD adapter plugin
#   dashboards/plugins/smart-reports-core/  — @smart/reports-core shared lib
#
# First build: ~10-15 min (clones OSD source + yarn bootstrap).
# Source-only changes: ~4 min (bootstrap layer stays cached).
# Changing package.json or opensearch_dashboards.json: ~10 min (re-bootstraps).
#
# To use, update docker-compose-dev.yml dashboards service:
#   dockerfile: Dockerfiles/dashboards-plugins.Dockerfile

ARG OSD_VERSION=3.6.0
ARG NODE_VERSION=20.19.0

# ============================================================
# Stage 1: Compile smart-reports against OSD source
# ============================================================
FROM node:${NODE_VERSION} AS plugin-builder

ARG OSD_VERSION

# OSD refuses to run as root — create a build user
RUN useradd -m -s /bin/bash builder
WORKDIR /build
RUN chown builder:builder /build

USER builder

# Clone OSD source at the exact version tag
RUN git clone --depth 1 --branch ${OSD_VERSION} \
    https://github.com/opensearch-project/OpenSearch-Dashboards.git osd

WORKDIR /build/osd

# Copy manifests first — bootstrap is cached until these change (~10 min saved)
COPY --chown=builder:builder dashboards/plugins/smart-reports/package.json \
    /build/osd/plugins/smart-reports/package.json
COPY --chown=builder:builder dashboards/plugins/smart-reports/opensearch_dashboards.json \
    /build/osd/plugins/smart-reports/opensearch_dashboards.json

# Bootstrap OSD + plugins
RUN yarn osd bootstrap

# Install @smart/reports-core runtime deps into OSD's node_modules.
# yarn osd bootstrap doesn't hoist plugin deps to the OSD root, so webpack
# can't resolve them when walking up from the dist/ real path.
RUN npm install --no-save --legacy-peer-deps html2canvas@1.4.1 jspdf@2.5.1

# ── @smart/reports-core ───────────────────────────────────────────────────────
COPY --chown=builder:builder dashboards/plugins/smart-reports-core /build/smart-reports-core

# Symlink node_modules before tsc runs so @types/react etc. are found
RUN ln -s /build/osd/node_modules /build/smart-reports-core/node_modules

RUN node_modules/.bin/tsc -p /build/smart-reports-core/tsconfig.build.json

# Expose @smart/reports-core to the OSD optimizer
RUN mkdir -p node_modules/@smart && \
    ln -s /build/smart-reports-core node_modules/@smart/reports-core

# Copy full plugin source (invalidates only the steps below)
COPY --chown=builder:builder dashboards/plugins/smart-reports \
    /build/osd/plugins/smart-reports

# Copy core as sibling so relative imports resolve the same way as in dev
COPY --chown=builder:builder dashboards/plugins/smart-reports-core \
    /build/osd/plugins/smart-reports-core

# Compile server-side TypeScript
RUN cd plugins/smart-reports && \
    ../../node_modules/.bin/tsc --project tsconfig.server.json

# Build client-side bundle
RUN node scripts/build_opensearch_dashboards_platform_plugins --verbose && \
    echo "--- verifying bundle ---" && \
    ls plugins/smart-reports/target/public/smartReports.plugin.js

# ============================================================
# Stage 2: Malcolm production image (mirrors dashboards.Dockerfile)
# ============================================================
FROM opensearchproject/opensearch-dashboards:3.6.0

LABEL maintainer="malcolm@inl.gov"
LABEL org.opencontainers.image.authors='malcolm@inl.gov'
LABEL org.opencontainers.image.url='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.documentation='https://github.com/idaholab/Malcolm/blob/master/README.md'
LABEL org.opencontainers.image.source='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.vendor='Idaho National Laboratory'
LABEL org.opencontainers.image.title='ghcr.io/idaholab/malcolm/opensearch-dashboards'
LABEL org.opencontainers.image.description='Malcolm container providing OpenSearch Dashboards (with SMART plugins)'

ARG DEFAULT_UID=1000
ARG DEFAULT_GID=1000
ENV DEFAULT_UID=$DEFAULT_UID
ENV DEFAULT_GID=$DEFAULT_GID
ENV PUSER="opensearch-dashboards"
ENV PGROUP="opensearch-dashboards"
ENV PUSER_PRIV_DROP=true
USER root

ENV TERM=xterm

ENV TINI_VERSION=v0.19.0
ENV TINI_URL=https://github.com/krallin/tini/releases/download/${TINI_VERSION}/tini

ARG NODE_OPTIONS="--max_old_space_size=4096"
ENV NODE_OPTIONS=$NODE_OPTIONS

ENV PATH="/data:${PATH}"

USER root

RUN export BINARCH=$(uname -m | sed 's/x86_64/amd64/' | sed 's/aarch64/arm64/') && \
    yum install -y curl-minimal psmisc findutils util-linux jq openssl rsync procps-ng python3 zip unzip && \
    yum remove -y vim-* && \
    usermod -a -G tty ${PUSER} && \
    mkdir -p /usr/share/opensearch-dashboards/config /usr/share/opensearch-dashboards/data && \
    chown -R root:root /usr/share/opensearch-dashboards && \
    find /usr/share/opensearch-dashboards -type d -exec chmod a+rx,go-w {} + && \
    find /usr/share/opensearch-dashboards -type f -exec chmod a+r,go-w {} + && \
    chown --silent -R ${PUSER}:${PGROUP} /usr/share/opensearch-dashboards/config /usr/share/opensearch-dashboards/data && \
    chmod -R u+rwX,go-rwx /usr/share/opensearch-dashboards/config /usr/share/opensearch-dashboards/data && \
    curl -sSLf -o /usr/bin/tini "${TINI_URL}-${BINARCH}" && \
      chmod +x /usr/bin/tini && \
    yum clean all && \
    rm -rf /var/cache/yum

COPY --from=ghcr.io/mmguero-dev/gostatic --chmod=755 /goStatic /usr/bin/goStatic
ADD --chmod=755 shared/bin/docker-uid-gid-setup.sh /usr/local/bin/
ADD --chmod=755 shared/bin/service_check_passthrough.sh /usr/local/bin/
ADD --chmod=755 container-health-scripts/dashboards.sh /usr/local/bin/container_health.sh
ADD --chmod=755 dashboards/scripts/docker_entrypoint.sh /usr/local/bin/
ADD --chmod=644 dashboards/opensearch_dashboards.yml /usr/share/opensearch-dashboards/config/opensearch_dashboards.orig.yml
ADD --chmod=755 dashboards/scripts/docker_entrypoint.sh /usr/local/bin/
ADD --chmod=644 scripts/malcolm_utils.py /usr/local/bin/
ADD --chmod=644 scripts/malcolm_constants.py /usr/local/bin/

# Copy compiled smart-reports plugin and fix permissions to match the rest of OSD
COPY --from=plugin-builder --chown=root:root /build/osd/plugins/smart-reports \
    /usr/share/opensearch-dashboards/plugins/smart-reports
RUN find /usr/share/opensearch-dashboards/plugins/smart-reports -type d -exec chmod a+rx,go-w {} + && \
    find /usr/share/opensearch-dashboards/plugins/smart-reports -type f -exec chmod a+r,go-w {} +

ENV PUSER_CHOWN="/usr/share/opensearch-dashboards/config;/usr/share/opensearch-dashboards/data"

VOLUME ["/usr/share/opensearch-dashboards/config"]
VOLUME ["/usr/share/opensearch-dashboards/data"]

ENTRYPOINT ["/usr/bin/tini", \
            "--", \
            "/usr/local/bin/docker-uid-gid-setup.sh", \
            "/usr/local/bin/service_check_passthrough.sh", \
            "-s", "dashboards", \
            "/usr/local/bin/docker_entrypoint.sh"]

CMD ["/usr/share/opensearch-dashboards/opensearch-dashboards-docker-entrypoint.sh"]

EXPOSE 5601

ARG BUILD_DATE
ARG MALCOLM_VERSION
ARG VCS_REVISION
ENV BUILD_DATE=$BUILD_DATE
ENV MALCOLM_VERSION=$MALCOLM_VERSION
ENV VCS_REVISION=$VCS_REVISION

LABEL org.opencontainers.image.created=$BUILD_DATE
LABEL org.opencontainers.image.version=$MALCOLM_VERSION
LABEL org.opencontainers.image.revision=$VCS_REVISION

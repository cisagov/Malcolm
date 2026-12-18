FROM opensearchproject/opensearch-dashboards:3.10.0 AS osd

# Compile the custom plugins under dashboards/custom-plugins against OSD source
#   at the same version as the image above (read from its package.json, so the
#   FROM line stays the only place the version is set). A directory with an
#   opensearch_dashboards.json is a plugin; one without is a shared library that
#   gets compiled and copied into each plugin's node_modules.
FROM node:22.23.0 AS plugin-builder

RUN mkdir -p /build && chown node:node /build
USER node
WORKDIR /build

COPY --from=osd /usr/share/opensearch-dashboards/package.json /tmp/osd-package.json
RUN set -eu; \
    OSD_VERSION="$(node -p 'require("/tmp/osd-package.json").version')"; \
    [ -n "${OSD_VERSION}" ]; \
    git clone --depth 1 --branch "${OSD_VERSION}" \
      https://github.com/opensearch-project/OpenSearch-Dashboards.git osd

WORKDIR /build/osd

# Plugins must be compiled on the same Node major OSD runs on. Bump the
#   node:<version> image above when this fails after an OSD bump.
RUN set -eu; \
    have="$(node --version | tr -dc '0-9.')"; \
    want="$(cat .nvmrc 2>/dev/null | tr -dc '0-9.')"; \
    if [ -z "${want}" ]; then \
      echo "WARNING: no .nvmrc in OSD source, can't check node ${have}" >&2; \
    elif [ "${have%%.*}" != "${want%%.*}" ]; then \
      echo "ERROR: building with node ${have}, OSD wants ${want}" >&2; exit 1; \
    elif [ "${have}" != "${want}" ]; then \
      echo "WARNING: building with node ${have}, OSD wants ${want}" >&2; \
    fi

# The slow part (~10 min). Plugin sources are copied after it so edits to them
#   don't invalidate this layer.
RUN yarn osd bootstrap

COPY --chown=node:node dashboards/custom-plugins /build/osd/plugins/

# Each directory's runtime deps go in its own node_modules from its own lockfile,
#   so nothing touches OSD's root node_modules. --legacy-peer-deps has to match
#   how the lockfiles were generated (react and @elastic/eui are peers OSD supplies).
RUN set -eu; \
    for dir in plugins/*/; do \
      [ -f "${dir}package.json" ] || continue; \
      if [ ! -f "${dir}package-lock.json" ]; then \
        ndeps="$(node -p "Object.keys(require('/build/osd/${dir}package.json').dependencies||{}).length")"; \
        if [ "${ndeps}" != "0" ]; then \
          echo "ERROR: ${dir} declares dependencies but has no package-lock.json" >&2; exit 1; \
        fi; \
        continue; \
      fi; \
      ( cd "${dir}" && npm ci --ignore-scripts --omit=dev --legacy-peer-deps ); \
    done

# Shared libraries: compile the server-safe part (tsconfig.server.json, if any),
#   then copy into each plugin's node_modules so plugins can import them by bare
#   specifier. Only plugin directories ship, so a relative require reaching
#   outside the plugin would fail at runtime.
RUN set -eu; \
    for lib in plugins/*/; do \
      [ -f "${lib}opensearch_dashboards.json" ] && continue; \
      [ -f "${lib}package.json" ] || continue; \
      name="$(basename "${lib}")"; \
      if [ -f "${lib}tsconfig.server.json" ]; then \
        ( cd "${lib}" && /build/osd/node_modules/.bin/tsc --project tsconfig.server.json ); \
      fi; \
      for plug in plugins/*/; do \
        [ -f "${plug}opensearch_dashboards.json" ] || continue; \
        mkdir -p "${plug}node_modules"; \
        rm -rf "${plug}node_modules/${name}"; \
        cp -a "${lib%/}" "${plug}node_modules/${name}"; \
      done; \
    done

# Compile each plugin's server-side TypeScript and make sure the emitted entry
#   point loads, which catches unresolvable requires here instead of at startup.
RUN set -eu; \
    found=0; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      found=$((found + 1)); \
      if [ -f "${dir}/tsconfig.server.json" ]; then \
        ( cd "${dir}" && /build/osd/node_modules/.bin/tsc --project tsconfig.server.json ); \
      fi; \
      if [ -f "${dir}/server/index.js" ]; then \
        node -e "require('/build/osd/${dir}/server/index.js')" >/dev/null; \
      fi; \
    done; \
    if [ "${found}" -eq 0 ]; then \
      echo "ERROR: no plugin manifest found under dashboards/custom-plugins" >&2; exit 1; \
    fi

# Client-side bundles. The optimizer finds everything under plugins/ on its own.
RUN node scripts/build_opensearch_dashboards_platform_plugins --verbose

# OSD only logs a warning and skips a plugin whose opensearchDashboardsVersion
#   doesn't match, so fail here instead. "opensearchDashboards" is OSD's
#   always-compatible sentinel. Then collect only the plugin directories (not
#   the shared libraries) for the runtime image.
RUN set -eu; \
    osd_version="$(node -p 'require("/build/osd/package.json").version')"; \
    mkdir -p /build/installable; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      id="$(node -p "require('/build/osd/${manifest}').id")"; \
      declared="$(node -p "require('/build/osd/${manifest}').opensearchDashboardsVersion")"; \
      if [ "${declared}" != "opensearchDashboards" ] && [ "${declared}" != "${osd_version}" ]; then \
        echo "ERROR: ${id} declares OSD ${declared}, this is ${osd_version}" >&2; exit 1; \
      fi; \
      if [ ! -f "${dir}/target/public/${id}.plugin.js" ]; then \
        echo "ERROR: ${id} produced no bundle at ${dir}/target/public/${id}.plugin.js" >&2; exit 1; \
      fi; \
      cp -a "${dir}" /build/installable/; \
    done

FROM osd AS permissions

ENV PUSER="opensearch-dashboards"
ENV PGROUP="opensearch-dashboards"
ENV OPENSEARCH_DASHBOARDS_HOME=/usr/share/opensearch-dashboards

USER root
# ownership and modes for these get normalized along with the rest of the install below
COPY --from=plugin-builder /build/installable/ $OPENSEARCH_DASHBOARDS_HOME/plugins/
RUN yum install -y findutils && \
    rm -rf $OPENSEARCH_DASHBOARDS_HOME/config/opensearch.example.org.key \
           $OPENSEARCH_DASHBOARDS_HOME/config/opensearch.example.org.cert \
           $OPENSEARCH_DASHBOARDS_HOME/node/fallback && \
    mkdir -p $OPENSEARCH_DASHBOARDS_HOME/config $OPENSEARCH_DASHBOARDS_HOME/data && \
    chown -R root:root $OPENSEARCH_DASHBOARDS_HOME && \
    find $OPENSEARCH_DASHBOARDS_HOME -type d -exec chmod a+rx,go-w {} + && \
    find $OPENSEARCH_DASHBOARDS_HOME -type f -exec chmod a+r,go-w {} + && \
    mkdir -p $OPENSEARCH_DASHBOARDS_HOME/config $OPENSEARCH_DASHBOARDS_HOME/data && \
    chown --silent -R ${PUSER}:${PGROUP} \
      $OPENSEARCH_DASHBOARDS_HOME/config \
      $OPENSEARCH_DASHBOARDS_HOME/data && \
    chmod -R u+rwX,go-rwx \
      $OPENSEARCH_DASHBOARDS_HOME/config \
      $OPENSEARCH_DASHBOARDS_HOME/data

FROM redhat/ubi9-minimal:latest AS ubi-micro-build

LABEL maintainer="malcolm@inl.gov"
LABEL org.opencontainers.image.authors='malcolm@inl.gov'
LABEL org.opencontainers.image.url='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.documentation='https://github.com/idaholab/Malcolm/blob/master/README.md'
LABEL org.opencontainers.image.source='https://github.com/idaholab/Malcolm'
LABEL org.opencontainers.image.vendor='Idaho National Laboratory'
LABEL org.opencontainers.image.title='ghcr.io/idaholab/malcolm/opensearch-dashboards'
LABEL org.opencontainers.image.description='Malcolm container providing OpenSearch Dashboards'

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

ENV JQ_VERSION="1.8.2"
ENV JQ_URL="https://github.com/jqlang/jq/releases/download/jq-${JQ_VERSION}/jq-linux-"

ARG NODE_OPTIONS="--max_old_space_size=4096"
ENV NODE_OPTIONS=$NODE_OPTIONS
ENV OPENSEARCH_DASHBOARDS_HOME=/usr/share/opensearch-dashboards
ENV PATH="$PATH:$OPENSEARCH_DASHBOARDS_HOME/bin"

USER root

RUN --mount=type=bind,source=shared/bin/install-verified-binary.sh,target=/usr/local/share/install-verified-binary.sh,ro \
    --mount=type=bind,source=shared/pins/binaries.sha256,target=/usr/local/share/binaries.sha256,ro \
    microdnf install -y \
        bash \
        curl-minimal \
        findutils \
        gawk \
        gzip \
        nss \
        openssl \
        procps-ng \
        psmisc \
        python3 \
        rsync \
        shadow-utils \
        tar \
        unzip \
        util-linux \
        which \
        xorg-x11-fonts-Type1 \
        zip && \
    groupadd -g $DEFAULT_GID $PGROUP && \
        adduser -u $DEFAULT_UID -g $DEFAULT_GID -d $OPENSEARCH_DASHBOARDS_HOME $PUSER && \
    usermod -a -G tty ${PUSER} && \
    sh /usr/local/share/install-verified-binary.sh /usr/local/bin/tini "${TINI_URL}-{arch}" "tini_${TINI_VERSION}_linux_{arch}" && \
    sh /usr/local/share/install-verified-binary.sh /usr/local/bin/jq "${JQ_URL}{arch}" "jq_${JQ_VERSION}_linux_{arch}" && \
    microdnf clean all && \
    rm -rf /var/cache/dnf /var/cache/yum

COPY --from=ghcr.io/mmguero-dev/gostatic:latest@sha256:cba944f026b430ba5db45f563b32b0ad849703ae5996d3a30ce5deffd1ef9112 --chmod=755 /goStatic /usr/bin/goStatic
ADD --chmod=755 shared/bin/docker-uid-gid-setup.sh /usr/local/bin/
ADD --chmod=755 shared/bin/service_check_passthrough.sh /usr/local/bin/
ADD --chmod=755 container-health-scripts/dashboards.sh /usr/local/bin/container_health.sh
ADD --chmod=755 dashboards/scripts/docker_entrypoint.sh /usr/local/bin/
COPY --from=permissions $OPENSEARCH_DASHBOARDS_HOME $OPENSEARCH_DASHBOARDS_HOME
ADD --chmod=644 dashboards/opensearch_dashboards.yml $OPENSEARCH_DASHBOARDS_HOME/config/opensearch_dashboards.orig.yml
ADD --chmod=644 dashboards/scripts/keepalive-finish-fix.js /usr/local/lib/keepalive-finish-fix.js
ADD --chmod=644 dashboards/scripts/socket-timeout-guard.js /usr/local/lib/socket-timeout-guard.js
ENV NODE_OPTIONS="$NODE_OPTIONS --require /usr/local/lib/keepalive-finish-fix.js --require /usr/local/lib/socket-timeout-guard.js"
ADD --chmod=644 scripts/malcolm_utils.py /usr/local/bin/
ADD --chmod=644 scripts/malcolm_constants.py /usr/local/bin/

# Make sure OSD's own discovery lists each custom plugin, not just that it's on
#   disk. jq rather than node since there's no node on PATH here. The filter uses
#   + concatenation instead of jq string interpolation to keep backslashes out
#   of the RUN line.
USER ${PUSER}
RUN set -eu; \
    installed="$($OPENSEARCH_DASHBOARDS_HOME/bin/opensearch-dashboards-plugin list)"; \
    for manifest in $OPENSEARCH_DASHBOARDS_HOME/plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      expected="$(jq -r '.id + "@" + .version' "${manifest}")"; \
      printf '%s\n' "${installed}" | grep -qxF "${expected}" || { \
        echo "ERROR: OSD does not list ${expected} as installed. It lists:" >&2; \
        printf '%s\n' "${installed}" >&2; \
        exit 1; \
      }; \
    done
USER root

# This is in part to handle an issue when running with rootless podman and
#   "userns_mode: keep-id". It seems that anything defined as a VOLUME
#   in the Dockerfile is getting set with an ownership of 999:999.
#   This is to override that, although I'm not yet sure if there are
#   other implications. See containers/podman#23347.
ENV PUSER_CHOWN="$OPENSEARCH_DASHBOARDS_HOME/config;$OPENSEARCH_DASHBOARDS_HOME/data"

# see PUSER_CHOWN comment above
VOLUME ["/usr/share/opensearch-dashboards/config"]
VOLUME ["/usr/share/opensearch-dashboards/data"]

ENTRYPOINT ["/usr/local/bin/tini", \
            "--", \
            "/usr/local/bin/docker-uid-gid-setup.sh", \
            "/usr/local/bin/service_check_passthrough.sh", \
            "-s", "dashboards", \
            "/usr/local/bin/docker_entrypoint.sh"]

CMD ["/usr/share/opensearch-dashboards/opensearch-dashboards-docker-entrypoint.sh"]

EXPOSE 5601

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
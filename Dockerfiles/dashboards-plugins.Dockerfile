# dashboards-plugins.Dockerfile
#
# Compiles custom OpenSearch Dashboards plugins and layers them onto the image
# dashboards.Dockerfile produces.
#
# This is an OVERLAY, not a replacement. Stage 2 is
# `FROM ${DASHBOARDS_IMAGE}` — the already-built Malcolm dashboards image — so
# dashboards.Dockerfile stays the single definition of the runtime: its base,
# its package set, its permission hardening, its checksum-verified binaries and
# its NODE_OPTIONS shims are all inherited rather than restated.
#
# It used to be a drop-in replacement that re-implemented that runtime stage by
# hand, and the copy silently fell behind upstream: the image shipped without
# `--require keepalive-finish-fix.js` (whose absence lets a leaked keepalive
# socket kill the OSD process), kept the example TLS keypair upstream deletes,
# downloaded tini unverified, floated the goStatic tag, and came out ~2 GB
# larger because it installed packages over the OSD image instead of building
# from ubi9-minimal. Inheriting the image makes that class of drift impossible.
#
# Plugin source expected at (relative to Malcolm repo root):
#   dashboards/plugins/smart-reports/       — OSD adapter plugin
#   dashboards/plugins/smart-reports-core/  — @smart/reports-core shared lib
#
# First build: ~10-15 min (clones OSD source + yarn bootstrap).
# Source-only changes: ~4 min (bootstrap layer stays cached).
# Changing package.json or opensearch_dashboards.json: ~10 min (re-bootstraps).
#
# Not built directly by docker-compose, because it needs the dashboards image
# to exist first. Use:
#   scripts/build.sh --custom-plugins
# which builds dashboards.Dockerfile, then this file on top of the result.

ARG OSD_VERSION=3.9.0
# Matches the Node bundled in opensearchproject/opensearch-dashboards:3.9.0
# (verify with: docker run --rm --entrypoint /bin/sh \
#   opensearchproject/opensearch-dashboards:${OSD_VERSION} -c './node/bin/node --version')
# so the plugin is compiled on the same runtime that will execute it.
# Constraints this must satisfy: OSD's engines say node <23, and
# @babel/eslint-parser 8.x (pulled in by yarn osd bootstrap) requires
# >=22.18.0 — anything older dies with "engine node is incompatible".
ARG NODE_VERSION=22.23.0

# The dashboards image to layer the plugins onto; see stage 2. Declared here
# because an ARG referenced by a FROM must appear before the first stage.
#
# The default is deliberately a non-existent image rather than empty or a real
# one: scripts/build.sh always passes the actual tag, and anyone invoking docker
# build directly should fail naming what to set, not silently build against
# some other image. It must still be a syntactically valid reference, or
# BuildKit warns InvalidDefaultArgInFrom on every build.
ARG DASHBOARDS_IMAGE=dashboards-image-arg-is-required:invalid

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
#
# Keep this list to direct runtime deps only, and never name a package that
# OSD's yarn.lock already resolves. npm resolves transitive deps fresh and
# ignores that lockfile, so naming one drags the tree off its locked version:
# measured on OSD 3.9.0, adding @babel/types@7.29.11 here moved the hoisted
# copy off the locked 7.29.7. html2canvas and jspdf pull in only
# @babel/runtime, which OSD does not pin, so they perturb nothing.
#
# @babel/types is the specific trap. Its 7.29.15 release (2026-11-20) put
# `infer N extends Node` in its .d.ts, which needs TypeScript >= 4.8; OSD
# 3.6.0 pinned 4.6.4, so every build from that date failed with TS1005. OSD
# 3.9.0 pins TypeScript 6.0.2 and locks @babel/types at 7.29.7, so the
# lockfile is the fix — pinning a version here only fights it.
RUN babel_types_locked="$(node -p 'require("@babel/types/package.json").version')" && \
    npm install --no-save --legacy-peer-deps \
      html2canvas@1.4.1 \
      jspdf@2.5.1 && \
    babel_types_now="$(node -p 'require("@babel/types/package.json").version')" && \
    echo "--- @babel/types ${babel_types_locked} -> ${babel_types_now} ---" && \
    if [ "${babel_types_now}" != "${babel_types_locked}" ]; then \
      echo "ERROR: this npm install moved @babel/types off the version yarn.lock" >&2; \
      echo "       resolved (${babel_types_locked} -> ${babel_types_now}). A newer" >&2; \
      echo "       @babel/types can use TypeScript syntax the pinned tsc cannot" >&2; \
      echo "       parse, which fails later as TS1005. Remove whatever package" >&2; \
      echo "       above pulled it in." >&2; \
      exit 1; \
    fi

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

# Fail the build if the plugin would be skipped at runtime. A bundle on disk is
# not proof the plugin loads: OSD compares the manifest's
# opensearchDashboardsVersion against its own and logs
#   Plugin "<id>" is version "X", but used OpenSearch Dashboards version is "Y".
# then carries on, so a stale manifest yields a green build and a silently
# missing plugin. The literal "opensearchDashboards" is OSD's documented
# ALWAYS_COMPATIBLE_VERSION sentinel, which is what keeps this in step with
# OSD_VERSION without hardcoding it in two places.
RUN set -eu; \
    expected="$(node -e 'process.stdout.write(require("./package.json").version)')"; \
    declared="$(node -e 'process.stdout.write(require("./plugins/smart-reports/opensearch_dashboards.json").opensearchDashboardsVersion)')"; \
    echo "--- OSD ${expected}; smart-reports declares ${declared} ---"; \
    if [ "${declared}" != "opensearchDashboards" ] && [ "${declared}" != "${expected}" ]; then \
      echo "ERROR: smart-reports manifest declares OSD ${declared} but this is OSD ${expected}." >&2; \
      echo "       OSD would log a version warning and skip the plugin." >&2; \
      echo "       Set opensearchDashboardsVersion to \"opensearchDashboards\" or \"${expected}\"." >&2; \
      exit 1; \
    fi

# ============================================================
# Stage 2: layer the compiled plugins onto the Malcolm dashboards image
# ============================================================
# DASHBOARDS_IMAGE is the image dashboards.Dockerfile built. It is declared in
# the global ARG block at the top of this file, because an ARG referenced by a
# FROM must precede the first stage to be in scope. Everything about the
# runtime -- base image, packages, users, permissions, verified binaries,
# entrypoint, NODE_OPTIONS shims -- comes with that image, so nothing below
# restates any of it. Only the plugin is added.
FROM ${DASHBOARDS_IMAGE}

LABEL org.opencontainers.image.description='Malcolm container providing OpenSearch Dashboards (with custom plugins)'

USER root

# Copy the compiled plugin, matching the ownership and permissions
# dashboards.Dockerfile applies to the rest of the OSD install.
COPY --from=plugin-builder --chown=root:root /build/osd/plugins/smart-reports \
    /usr/share/opensearch-dashboards/plugins/smart-reports
RUN find /usr/share/opensearch-dashboards/plugins/smart-reports -type d -exec chmod a+rx,go-w {} + && \
    find /usr/share/opensearch-dashboards/plugins/smart-reports -type f -exec chmod a+r,go-w {} +

# The plugin must be listed by OSD's own plugin discovery, not merely present on
# disk. Runs as PUSER because OSD refuses to run as root.
USER ${PUSER}
RUN /usr/share/opensearch-dashboards/bin/opensearch-dashboards-plugin list | grep -qx 'smartReports@0.1.0'
USER root

# Re-declare the build metadata the base image received, so the overlay's own
# labels reflect this build rather than the dashboards build underneath it.
ARG BUILD_DATE
ARG MALCOLM_VERSION
ARG VCS_REVISION
ENV BUILD_DATE=$BUILD_DATE
ENV MALCOLM_VERSION=$MALCOLM_VERSION
ENV VCS_REVISION=$VCS_REVISION

LABEL org.opencontainers.image.created=$BUILD_DATE
LABEL org.opencontainers.image.version=$MALCOLM_VERSION
LABEL org.opencontainers.image.revision=$VCS_REVISION

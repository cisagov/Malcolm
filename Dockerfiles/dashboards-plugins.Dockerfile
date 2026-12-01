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
# No plugin is named anywhere in this file. Every directory under
# dashboards/custom-plugins/ that contains an opensearch_dashboards.json is built, and
# directories without one are treated as shared libraries and copied alongside
# so relative imports between them resolve as they do in a development
# checkout. Dropping a plugin in is therefore the whole of the configuration.
#
# dashboards/custom-plugins/ is gitignored the same way netbox/custom-plugins is, so a
# stock checkout has nothing to build and produces a vanilla image.
#
# A plugin must declare the "opensearchDashboards" sentinel as its
# opensearchDashboardsVersion, so it stays compatible across OSD_VERSION bumps
# without the version being restated; the build rejects anything else that does
# not match exactly.
#
# If a plugin needs runtime dependencies hoisted into OSD's node_modules, pass
# them via OSD_PLUGIN_NPM_DEPS (see the comment on that ARG — the constraint
# there is not obvious).
#
# First build: ~10-15 min (clones OSD source + yarn bootstrap).
# Plugin source changes: ~4 min (the bootstrap layer stays cached).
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
# Stage 1: compile the plugins under dashboards/custom-plugins against OSD source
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

# Bootstrap OSD before the plugin sources are copied in, so editing a plugin
# never invalidates this layer — it is by far the most expensive step (~10 min).
RUN yarn osd bootstrap

# Install plugin runtime dependencies into OSD's node_modules. yarn osd
# bootstrap does not hoist plugin deps to the OSD root, so webpack cannot
# resolve them when walking up from the plugin's real path.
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
ARG OSD_PLUGIN_NPM_DEPS="html2canvas@1.4.1 jspdf@2.5.1"
RUN babel_types_locked="$(node -p 'require("@babel/types/package.json").version')" && \
    npm install --no-save --legacy-peer-deps ${OSD_PLUGIN_NPM_DEPS} && \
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

# Copy every plugin directory in as-is. Sibling directories without a manifest
# (shared libraries) come along too, so relative imports between them resolve
# exactly as they do in a development checkout.
COPY --chown=builder:builder dashboards/custom-plugins /build/osd/plugins/

# Compile each plugin's server-side TypeScript, for those that have a server
# build. No plugin is named here: the set is whatever was copied in.
RUN set -eu; \
    found=0; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      found=$((found + 1)); \
      if [ -f "${dir}/tsconfig.server.json" ]; then \
        echo "--- tsc server: ${dir} ---"; \
        ( cd "${dir}" && /build/osd/node_modules/.bin/tsc --project tsconfig.server.json ); \
      fi; \
    done; \
    if [ "${found}" -eq 0 ]; then \
      echo "ERROR: no plugin manifest found under dashboards/custom-plugins/." >&2; \
      echo "       Each plugin needs <dir>/opensearch_dashboards.json." >&2; \
      exit 1; \
    fi; \
    echo "--- ${found} plugin(s) to build ---"

# Build the client-side bundles. The optimizer discovers every plugin under
# plugins/ by itself.
RUN node scripts/build_opensearch_dashboards_platform_plugins --verbose

# Verify each plugin actually produced a bundle and would not be skipped at
# runtime. A bundle on disk is not proof the plugin loads: OSD compares the
# manifest's opensearchDashboardsVersion against its own and only logs
#   Plugin "<id>" is version "X", but used OpenSearch Dashboards version is "Y".
# before carrying on, so a stale manifest yields a green build and a silently
# missing plugin. The literal "opensearchDashboards" is OSD's documented
# ALWAYS_COMPATIBLE_VERSION sentinel, which keeps a plugin in step with
# OSD_VERSION without restating the version anywhere.
RUN set -eu; \
    osd_version="$(node -p 'require("/build/osd/package.json").version')"; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      id="$(node -p "require('/build/osd/${manifest}').id")"; \
      declared="$(node -p "require('/build/osd/${manifest}').opensearchDashboardsVersion")"; \
      echo "--- ${id}: OSD ${osd_version}, declares ${declared} ---"; \
      if [ "${declared}" != "opensearchDashboards" ] && [ "${declared}" != "${osd_version}" ]; then \
        echo "ERROR: ${id} declares OSD ${declared} but this is OSD ${osd_version}." >&2; \
        echo "       OSD would log a version warning and skip the plugin." >&2; \
        echo "       Set opensearchDashboardsVersion to \"opensearchDashboards\"." >&2; \
        exit 1; \
      fi; \
      if [ ! -f "${dir}/target/public/${id}.plugin.js" ]; then \
        echo "ERROR: ${id} produced no bundle at ${dir}/target/public/${id}.plugin.js" >&2; \
        exit 1; \
      fi; \
    done

# Collect just the installable plugins into one directory for stage 2 to copy.
#
# Only directories with a manifest may ship: OSD treats every directory under
# plugins/ as a plugin and `opensearch-dashboards-plugin list` fails outright
# with "Unable to read opensearch_dashboards.json file for plugin <dir>" if one
# has no manifest. Shared-library siblings are needed at *build* time, to be
# resolved by relative imports and bundled into the output, but must not reach
# the runtime image.
RUN set -eu; \
    mkdir -p /build/installable; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      cp -a "${dir}" /build/installable/; \
    done; \
    echo "--- installable: $(ls /build/installable | tr '\\n' ' ')---"

# ============================================================
# Stage 2: layer the compiled plugins onto the Malcolm dashboards image
# ============================================================
# DASHBOARDS_IMAGE is the image dashboards.Dockerfile built. It is declared in
# the global ARG block at the top of this file, because an ARG referenced by a
# FROM must precede the first stage to be in scope. Everything about the
# runtime -- base image, packages, users, permissions, verified binaries,
# entrypoint, NODE_OPTIONS shims -- comes with that image, so nothing below
# restates any of it. Only the plugins are added.
FROM ${DASHBOARDS_IMAGE}

LABEL org.opencontainers.image.description='Malcolm container providing OpenSearch Dashboards (with custom plugins)'

USER root

# Copy the compiled plugins — only the manifest-bearing directories stage 1
# collected, never the shared-library siblings (see that step for why). No
# plugin is named here. Permissions match what dashboards.Dockerfile applies to
# the rest of the OSD install.
COPY --from=plugin-builder --chown=root:root /build/installable \
    /usr/share/opensearch-dashboards/plugins/
RUN find /usr/share/opensearch-dashboards/plugins -type d -exec chmod a+rx,go-w {} + && \
    find /usr/share/opensearch-dashboards/plugins -type f -exec chmod a+r,go-w {} +

# Each plugin must be listed by OSD's own discovery, not merely present on
# disk. Runs as PUSER because OSD refuses to run as root.
# jq rather than node, because the runtime image has no node on PATH (only the
# copy OSD bundles at node/bin/node) while dashboards.Dockerfile installs jq.
#
# The filter is written with + concatenation rather than jq's "\(.id)"
# interpolation on purpose: in a line-continued RUN, Docker's parser consumes
# the backslash, so jq would receive the literal string "(.id)@(.version)".
USER ${PUSER}
RUN set -eu; \
    installed="$(/usr/share/opensearch-dashboards/bin/opensearch-dashboards-plugin list)"; \
    for manifest in /usr/share/opensearch-dashboards/plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      expected="$(jq -r '.id + "@" + .version' "${manifest}")"; \
      if ! printf '%s\n' "${installed}" | grep -qxF "${expected}"; then \
        echo "ERROR: OSD does not list ${expected} as an installed plugin." >&2; \
        echo "Installed plugins:" >&2; \
        printf '%s\n' "${installed}" >&2; \
        exit 1; \
      fi; \
      echo "--- ${expected} installed ---"; \
    done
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

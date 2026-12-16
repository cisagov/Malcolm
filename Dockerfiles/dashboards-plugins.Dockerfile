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
# A plugin (or shared library) that needs runtime dependencies declares them in
# its own package.json and commits a package-lock.json next to it; the build
# runs `npm ci` per directory. Nothing needs to be passed in, and the build
# fails if dependencies are declared without a lockfile to pin them.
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

# Fingerprint OSD's own dependency manifests and the versions it actually
# resolved, so the plugin installs below can be proven not to have disturbed
# them. Taken after bootstrap because bootstrap itself may rewrite yarn.lock;
# the baseline is "OSD as built", not "OSD as cloned".
RUN set -eu; \
    md5sum yarn.lock package.json > /build/osd-deps.baseline; \
    node -p 'require("@babel/types/package.json").version' >> /build/osd-deps.baseline; \
    node -p 'require("typescript/package.json").version' >> /build/osd-deps.baseline; \
    cat /build/osd-deps.baseline

# Copy every plugin directory in as-is. Sibling directories without a manifest
# (shared libraries) come along too, so relative imports between them resolve
# exactly as they do in a development checkout.
COPY --chown=builder:builder dashboards/custom-plugins /build/osd/plugins/

# Install each directory's own runtime dependencies, from its own lockfile,
# into its own node_modules. No package is named here: the set is whatever the
# copied directories declare.
#
# WHY NOT into OSD's root node_modules (which is what this used to do):
# `npm install <pkg>` at the OSD root ignores OSD's yarn.lock and re-resolves
# the whole tree, so it can drag a package OSD pins off its locked version.
# Measured on OSD 3.9.0: adding @babel/types@7.29.11 that way moved the hoisted
# copy off the locked 7.29.7. @babel/types is the specific trap — its 7.29.15
# release (2026-11-20) put `infer N extends Node` in its .d.ts, which needs
# TypeScript >= 4.8, and every OSD 3.6.0 build from that date failed TS1005.
#
# Installing per-directory makes that structurally impossible: npm never writes
# to OSD's node_modules, so OSD's locked tree cannot be perturbed at all. Node
# resolution walks up from the importing file, so a dependency in the
# directory that imports it resolves first, and the optimizer (which sets no
# `resolve.modules` override) follows the same walk.
#
# `npm ci` not `npm install`: ci installs exactly the lockfile, fails if
# package.json and the lockfile disagree, and never silently re-resolves. That
# is what makes the pinning real — every transitive version is fixed and
# integrity-checked (sha512) rather than resolved fresh at build time. A
# floating transitive is a supply-chain hole: a malicious release would be
# pulled in silently, where a pinned one fails loudly.
#
# --ignore-scripts: dependency lifecycle scripts are arbitrary code executing
# at image-build time; nothing here needs them (core-js's is only a funding
# notice). --omit=dev: devDependencies are not shipped.
#
# --legacy-peer-deps is required, and must match the flag the lockfile was
# generated with. A plugin declares the platform's own libraries (react,
# @elastic/eui) as peerDependencies, because OSD supplies them at build time —
# installing a second copy here would bundle a duplicate React into the plugin.
# Without this flag npm ci also installs peers, finds them missing from a
# lockfile generated with it, and fails EUSAGE "package.json and
# package-lock.json are not in sync" listing every peer. Regenerate with:
#   npm install --package-lock-only --legacy-peer-deps
RUN set -eu; \
    for dir in plugins/*/; do \
      [ -f "${dir}package.json" ] || continue; \
      if [ ! -f "${dir}package-lock.json" ]; then \
        if [ "$(node -p "Object.keys(require('/build/osd/${dir}package.json').dependencies||{}).length")" != "0" ]; then \
          echo "ERROR: ${dir} declares dependencies but has no package-lock.json." >&2; \
          echo "       Run 'npm install --package-lock-only --legacy-peer-deps' in it" >&2; \
          echo "       and commit the lockfile, so builds are reproducible and every" >&2; \
          echo "       transitive version is pinned and integrity-checked." >&2; \
          exit 1; \
        fi; \
        continue; \
      fi; \
      echo "--- npm ci: ${dir} ---"; \
      ( cd "${dir}" && npm ci --ignore-scripts --omit=dev --legacy-peer-deps ); \
    done

# Assert the plugin installs did not perturb OSD's own dependency tree, by
# re-deriving the fingerprint taken right after bootstrap. The per-directory
# installs above should make this impossible; the check stays because the
# failure it guards is near-invisible — a silently moved OSD dependency
# surfaces much later as an unrelated TypeScript error (TS1005), which cost a
# day to diagnose the first time.
RUN set -eu; \
    { md5sum yarn.lock package.json; \
      node -p 'require("@babel/types/package.json").version'; \
      node -p 'require("typescript/package.json").version'; \
    } > /build/osd-deps.after; \
    if ! diff -u /build/osd-deps.baseline /build/osd-deps.after; then \
      echo "ERROR: a plugin install changed OSD's own dependency tree." >&2; \
      echo "       A plugin must declare deps in its own package.json and" >&2; \
      echo "       lockfile, which npm ci installs into that directory's own" >&2; \
      echo "       node_modules; nothing may write to OSD's root tree." >&2; \
      exit 1; \
    fi; \
    echo "--- OSD dependency tree unchanged by plugin installs ---"

# Make every shared library importable by every plugin under its own directory
# name, by placing a copy in each plugin's node_modules.
#
# A shared library is a directory with no opensearch_dashboards.json. It must
# not ship as a plugin — OSD treats every directory under plugins/ as one and
# `opensearch-dashboards-plugin list` fails outright on a missing manifest — so
# only plugin directories reach the runtime image. That makes a server-side
# relative import across the directory boundary unusable: tsc emits plain
# CommonJS (nothing inlines it, unlike the browser bundle), so
# `require('../../<lib>/x')` survives into the shipped JS and resolves to
# nothing at runtime. OSD then dies at startup with `Cannot find module`, which
# no earlier step in this file detects.
#
# So a plugin imports a shared library by bare specifier (`<dir-name>/path`),
# which resolves from the plugin's own node_modules here and in a development
# checkout alike. Nothing is named in this step; it is driven by which
# directories have a manifest and which do not.
#
# Copied rather than symlinked, because stage 2 collects plugin directories
# with `cp -a` and a link pointing outside the plugin would be copied dangling.
#
# The library is compiled first, in its own directory, by its own
# tsconfig.server.json if it has one. Node cannot require TypeScript, so
# copying the sources alone would reintroduce the same startup crash one level
# down.
#
# tsconfig.server.json, by convention, builds only the part of a library that
# is safe server-side: no DOM, no runtime dependencies the plugin build does
# not install. A library's full build typically compiles React components
# against peer dependencies the platform supplies only to the browser bundle,
# which cannot work here. A library without that file is taken to be
# browser-only (the optimizer compiles it itself) and is copied as-is.
RUN set -eu; \
    for lib in plugins/*/; do \
      [ -f "${lib}opensearch_dashboards.json" ] && continue; \
      [ -f "${lib}package.json" ] || continue; \
      name="$(basename "${lib}")"; \
      if [ -f "${lib}tsconfig.server.json" ]; then \
        echo "--- tsc shared lib: ${name} ---"; \
        ( cd "${lib}" && /build/osd/node_modules/.bin/tsc --project tsconfig.server.json ); \
      fi; \
      for plug in plugins/*/; do \
        [ -f "${plug}opensearch_dashboards.json" ] || continue; \
        mkdir -p "${plug}node_modules"; \
        rm -rf "${plug}node_modules/${name}"; \
        cp -a "${lib%/}" "${plug}node_modules/${name}"; \
        echo "--- shared lib ${name} -> ${plug}node_modules/ ---"; \
      done; \
    done

# Compile each plugin's server-side TypeScript, for those that have a server
# build. No plugin is named here: the set is whatever was copied in.
#
# This also compiles the shared-library copies placed in each plugin's
# node_modules above, because tsc emits each .js next to its .ts and the
# tsconfig's `paths` mapping pulls the library's sources into the program. The
# ordering matters: the copy must happen before this step, or the library would
# ship as TypeScript that Node cannot require.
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

# Prove every server-side require in the shipped output actually resolves.
#
# The failure this catches is a startup crash, not a build error, and it is
# invisible to every other check here: the bundle exists, the manifest is
# right, and OSD's plugin list passes — then the server dies loading the
# plugin. Resolving the emitted entry point here is the cheapest way to find
# that at build time rather than from a container log.
RUN set -eu; \
    for manifest in plugins/*/opensearch_dashboards.json; do \
      [ -f "${manifest}" ] || continue; \
      dir="$(dirname "${manifest}")"; \
      [ -f "${dir}/server/index.js" ] || continue; \
      node -e "require('/build/osd/${dir}/server/index.js')" >/dev/null || { \
        echo "ERROR: ${dir}'s compiled server entry point does not load." >&2; \
        echo "       A require in the emitted JS cannot be resolved — most" >&2; \
        echo "       likely a relative import reaching outside the plugin" >&2; \
        echo "       directory. Import shared libraries by bare specifier." >&2; \
        exit 1; \
      }; \
      echo "--- ${dir}: server entry point resolves ---"; \
    done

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

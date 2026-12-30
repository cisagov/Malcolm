#!/usr/bin/env bash

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

# Convert the PNG images used by the Malcolm documentation to lossless WebP
# and rewrite references to them, in place, under a documentation build tree.
#
# usage: docs-convert-images.sh [-v] [site-root]
#
#   -v         verbose (set -x)
#   site-root  directory containing docs/ and optionally README.md,
#              _config.yml, _includes/ and _layouts/ (default: .)
#
# Only PNGs under docs/images are considered. Subdirectories of docs/images
# named in DOCS_IMAGES_EXCLUDE are left alone (favicons, logos and icons are
# also copied directly into the nginx landing page and used for og:image).
# A PNG is replaced only when its WebP is smaller, and references are
# rewritten only for PNGs that were replaced.
#
# This deletes the original PNGs, so run it on a throwaway copy of the tree
# (a Docker build stage or the documentation_build.sh temporary directory),
# never on a git checkout.
#
# environment:
#   DOCS_IMAGES_EXCLUDE      space-separated paths relative to docs/images
#                            (default: "logo icon favicon hedgehog/logo")
#   DOCS_IMAGES_WEBP_METHOD  libwebp effort, 0 (fast) to 6 (smallest) (default: 6)
#   DOCS_IMAGES_JOBS         parallel conversions (default: nproc)

set -euo pipefail

DOCS_IMAGES_EXCLUDE="${DOCS_IMAGES_EXCLUDE:-logo icon favicon hedgehog/logo}"
DOCS_IMAGES_WEBP_METHOD="${DOCS_IMAGES_WEBP_METHOD:-6}"
DOCS_IMAGES_JOBS="${DOCS_IMAGES_JOBS:-$(nproc 2>/dev/null || echo 2)}"

if [[ "${1:-}" == "-v" ]]; then
  set -x
  shift
fi
SITE_ROOT="${1:-.}"
[[ "$SITE_ROOT" != "/" ]] && SITE_ROOT="${SITE_ROOT%/}"
DOCS_DIR="$SITE_ROOT/docs"
IMAGES_DIR="$DOCS_DIR/images"

function _die {
  echo "$(basename "${BASH_SOURCE[0]}"): $*" >&2
  exit 1
}

[[ -d "$IMAGES_DIR" ]] || _die "$IMAGES_DIR does not exist"

# ImageMagick 7 ships "magick"; 6 ships "convert"
if command -v magick >/dev/null 2>&1; then
  IM=(magick)
elif command -v convert >/dev/null 2>&1; then
  IM=(convert)
else
  _die "requires ImageMagick (magick or convert)"
fi

# distro packages often split codecs out (e.g., Alpine's imagemagick-webp), so
# fail loudly here rather than produce a half-converted tree
IM_FORMATS="$("${IM[@]}" -list format)"
for FMT in PNG WEBP; do
  grep -qE "^ *${FMT}\*? +${FMT} +rw" <<<"$IM_FORMATS" || \
    _die "ImageMagick cannot read and write $FMT (missing codec package?)"
done

function _size {
  wc -c <"$1" | tr -d ' '
}

# convert one PNG; keep whichever of the two is smaller
function _convert_one {
  local PNG="$1"
  local WEBP="${PNG%.png}.webp"
  "${IM[@]}" "$PNG" \
    -strip \
    -define webp:lossless=true \
    -define webp:method="$DOCS_IMAGES_WEBP_METHOD" \
    "$WEBP"
  if [[ -s "$WEBP" ]] && (( $(_size "$WEBP") < $(_size "$PNG") )); then
    rm -f "$PNG"
  else
    rm -f "$WEBP"
  fi
}

################################################################################
# find candidate PNGs, pruning excluded directories
PRUNE_ARGS=()
for DIR in $DOCS_IMAGES_EXCLUDE; do
  PRUNE_ARGS+=(-path "$IMAGES_DIR/${DIR%/}" -prune -o)
done
mapfile -d '' PNGS < <(find "$IMAGES_DIR" "${PRUNE_ARGS[@]}" -type f -name '*.png' -print0)

if (( ${#PNGS[@]} == 0 )); then
  echo "No PNG images to convert under $IMAGES_DIR"
  exit 0
fi

declare -A BEFORE_BYTES
for PNG in "${PNGS[@]}"; do
  BEFORE_BYTES["$PNG"]="$(_size "$PNG")"
done

################################################################################
# convert in parallel; wait -n surfaces a failed conversion through set -e
RUNNING=0
for PNG in "${PNGS[@]}"; do
  _convert_one "$PNG" &
  RUNNING=$((RUNNING + 1))
  if (( RUNNING >= DOCS_IMAGES_JOBS )); then
    wait -n
    RUNNING=$((RUNNING - 1))
  fi
done
while (( RUNNING > 0 )); do
  wait -n
  RUNNING=$((RUNNING - 1))
done

################################################################################
# build sed expressions for the PNGs that were replaced
SED_SCRIPT="$(mktemp)"
trap 'rm -f "$SED_SCRIPT"' EXIT

CONVERTED=0
KEPT=0
PNG_BYTES=0
WEBP_BYTES=0
for PNG in "${PNGS[@]}"; do
  WEBP="${PNG%.png}.webp"
  if [[ ! -e "$PNG" && -e "$WEBP" ]]; then
    CONVERTED=$((CONVERTED + 1))
    PNG_BYTES=$((PNG_BYTES + BEFORE_BYTES["$PNG"]))
    WEBP_BYTES=$((WEBP_BYTES + $(_size "$WEBP")))
    # path relative to docs/, minus extension (e.g., images/screenshots/foo)
    STEM="${PNG#"$DOCS_DIR/"}"
    STEM="${STEM%.png}"
    STEM_RE="$(sed -e 's/[][\.*^$+?(){}|#]/\\&/g' <<<"$STEM")"
    # The leading group requires a non-path character (or start of line) before
    # the reference, so images/foo.png does not match inside other/images/foo.png,
    # and the trailing group keeps foo.png from matching foo.pngx. The optional
    # prefix covers ./images/, ../images/, docs/images/ (README.md) and
    # /docs/images/ forms. The trailing group consumes a character the next
    # match may need as its leading one ("a.png b.png"), so each expression
    # loops on its own label until it stops matching.
    printf ':c%d\n' "$CONVERTED" >>"$SED_SCRIPT"
    printf 's#(^|[^A-Za-z0-9_./-])(/?(\\.\\.?/)?(docs/)?%s)\\.png($|[^A-Za-z0-9_-])#\\1\\2.webp\\5#g\n' \
      "$STEM_RE" >>"$SED_SCRIPT"
    printf 'tc%d\n' "$CONVERTED" >>"$SED_SCRIPT"
  else
    KEPT=$((KEPT + 1))
  fi
done

################################################################################
# rewrite references in the files Jekyll will render
if (( CONVERTED > 0 )); then
  mapfile -d '' TEXT_FILES < <(
    find "$SITE_ROOT" -maxdepth 1 -type f \( -name '*.md' -o -name '*.yml' \) -print0
    for DIR in docs _includes _layouts; do
      if [[ -d "$SITE_ROOT/$DIR" ]]; then
        find "$SITE_ROOT/$DIR" -type f \
          \( -name '*.md' -o -name '*.html' -o -name '*.yml' -o -name '*.css' -o -name '*.scss' \) \
          -print0
      fi
    done
  )
  if (( ${#TEXT_FILES[@]} > 0 )); then
    sed -E -i -f "$SED_SCRIPT" "${TEXT_FILES[@]}"
  fi
fi

echo "Converted $CONVERTED PNG image(s) to WebP ($PNG_BYTES -> $WEBP_BYTES bytes), kept $KEPT as PNG"

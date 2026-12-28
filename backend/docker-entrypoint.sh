#!/bin/sh
set -eu

BUNDLED="/app/bundled-plugins"
TARGET="${SAMPATI_PLUGINS_DIR:-/app/plugins}"

if [ -d "$BUNDLED" ]; then
  mkdir -p "$TARGET"
  for pack_dir in "$BUNDLED"/*; do
    [ -d "$pack_dir" ] || continue
    pack_name="$(basename "$pack_dir")"
    dst="$TARGET/$pack_name"
    src_ver="$(grep -E '^version:' "$pack_dir/manifest.yaml" 2>/dev/null | head -n1 || true)"
    dst_ver="$(grep -E '^version:' "$dst/manifest.yaml" 2>/dev/null | head -n1 || true)"
    if [ ! -d "$dst" ] || [ "$src_ver" != "$dst_ver" ]; then
      rm -rf "$dst"
      cp -a "$pack_dir" "$dst"
    fi
  done
fi

exec "$@"

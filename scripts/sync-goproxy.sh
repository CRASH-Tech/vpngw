#!/bin/sh
# Copies the goproxy node packages from a goproxy checkout into
# internal/goproxy, rewriting imports. The web UI and main package are not
# needed: vpngw drives the node through its Go API and has its own admin panel.
#
#   scripts/sync-goproxy.sh [path-to-goproxy]     (default: ./go-proxy)
set -eu
SRC=${1:-go-proxy}
DST=internal/goproxy
[ -d "$SRC/internal/node" ] || { echo "no goproxy checkout at $SRC" >&2; exit 1; }
rm -rf "$DST"
mkdir -p "$DST"
for d in "$SRC"/internal/*/; do
  name=$(basename "$d")
  [ "$name" = web ] && continue
  mkdir -p "$DST/$name"
  cp "$d"*.go "$DST/$name/"
done
find "$DST" -name '*.go' -exec sed -i 's#"goproxy/internal/#"vpngw/internal/goproxy/#' {} +
rev=$(git -C "$SRC" rev-parse --short HEAD 2>/dev/null || echo unknown)
dirty=$(git -C "$SRC" status --porcelain 2>/dev/null | head -1)
cat > "$DST/README.md" <<EOT
# goproxy (vendored)

Node packages of goproxy, copied by \`scripts/sync-goproxy.sh\` — do not edit
here; change goproxy and sync again.

Source revision: $rev${dirty:+ (with uncommitted changes)}
EOT
echo "synced goproxy $rev into $DST"

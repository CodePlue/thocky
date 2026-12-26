#!/usr/bin/env bash
# Build a Debian/Ubuntu .deb package for Thocky from a compiled binary.
# Usage: ./packaging/linux/build-deb.sh <path-to-thocky-binary> <version> [arch]
set -euo pipefail

BIN_PATH="${1:?usage: build-deb.sh <binary> <version> [arch]}"
VERSION="${2:?usage: build-deb.sh <binary> <version> [arch]}"
ARCH="${3:-amd64}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT_DIR="$ROOT_DIR/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$OUT_DIR"
mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/metainfo" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps" \
    "$STAGE/lib/udev/rules.d"

install -m 0755 "$BIN_PATH" "$STAGE/usr/bin/thocky"
install -m 0644 "$SCRIPT_DIR/io.github.codeplue.Thocky.desktop" "$STAGE/usr/share/applications/"
install -m 0644 "$SCRIPT_DIR/io.github.codeplue.Thocky.metainfo.xml" "$STAGE/usr/share/metainfo/"
install -m 0644 "$ROOT_DIR/assets/icons/hicolor/scalable/apps/io.github.codeplue.Thocky.svg" \
    "$STAGE/usr/share/icons/hicolor/scalable/apps/"
install -m 0644 "$SCRIPT_DIR/70-thocky.rules" "$STAGE/lib/udev/rules.d/70-thocky.rules"

for sz in 16 32 48 128 256 512; do
    src="$ROOT_DIR/assets/icons/hicolor/${sz}x${sz}/apps/io.github.codeplue.Thocky.png"
    if [ -f "$src" ]; then
        mkdir -p "$STAGE/usr/share/icons/hicolor/${sz}x${sz}/apps"
        install -m 0644 "$src" "$STAGE/usr/share/icons/hicolor/${sz}x${sz}/apps/"
    fi
done

cat > "$STAGE/DEBIAN/control" <<EOF
Package: thocky
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Thocky Contributors <CodePlue@users.noreply.github.com>
Homepage: https://codeplue.github.io/thocky/
Description: Modern, ergonomic native configurator for VIA and Vial keyboards & macropads
 Zero-browser, zero-WebHID desktop studio and background gesture daemon
 for QMK, VIA, and Vial keyboards and macropads.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
    udevadm trigger --subsystem-match=hidraw --action=add || true
    udevadm trigger --subsystem-match=misc --sysname-match=uinput --action=add || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

OUT_DEB="$OUT_DIR/thocky_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DEB"
echo "Built $OUT_DEB"

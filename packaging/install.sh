#!/bin/sh
# Thocky one-line Linux installer (user-space, zero root required for install)
# Usage: curl -fsSL https://raw.githubusercontent.com/CodePlue/thocky/main/packaging/install.sh | sh
set -eu

REPO="CodePlue/thocky"
ASSET="thocky-linux-x64"
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
TARGET="$BIN_DIR/thocky"

need() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "Error: '$1' is required to install Thocky." >&2
        exit 1
    }
}

need curl

echo "Fetching latest Thocky release..."
API_JSON=$(curl -fsSL -H "Accept: application/vnd.github+json" -A "Thocky-Installer" \
    "https://api.github.com/repos/$REPO/releases/latest")

TAG=$(printf '%s' "$API_JSON" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
if [ -z "$TAG" ]; then
    echo "Error: could not determine latest Thocky release from GitHub." >&2
    exit 1
fi

DL_URL="https://github.com/$REPO/releases/download/$TAG/$ASSET"
SUMS_URL="https://github.com/$REPO/releases/download/$TAG/SHA256SUMS.txt"

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading Thocky $TAG..."
curl -fsSL -A "Thocky-Installer" -o "$TMP_DIR/$ASSET" "$DL_URL"

if curl -fsSL -A "Thocky-Installer" -o "$TMP_DIR/SHA256SUMS.txt" "$SUMS_URL" 2>/dev/null; then
    EXPECTED=$(grep -E "[[:space:]]\*?$ASSET\$" "$TMP_DIR/SHA256SUMS.txt" | awk '{print $1}' | head -n 1 || true)
    if [ -n "$EXPECTED" ] && command -v sha256sum >/dev/null 2>&1; then
        ACTUAL=$(sha256sum "$TMP_DIR/$ASSET" | awk '{print $1}')
        if [ "$ACTUAL" != "$EXPECTED" ]; then
            echo "Error: SHA-256 checksum mismatch (expected $EXPECTED, got $ACTUAL)." >&2
            exit 1
        fi
        echo "Verified SHA-256 checksum."
    fi
fi

mkdir -p "$BIN_DIR"
install -m 0755 "$TMP_DIR/$ASSET" "$TARGET"

# Register .desktop entry, hicolor icon, and AppStream metadata for system search
"$TARGET" --install

echo ""
echo "Thocky $TAG installed to $TARGET"
case ":${PATH:-}:" in
    *":$BIN_DIR:"*) ;;
    *) echo "Tip: add $BIN_DIR to your PATH (export PATH=\"$BIN_DIR:\$PATH\")." ;;
esac
echo "Tip: for instant non-root USB HID access, click 'Allow Access & Connect' in Thocky or run:"
echo "  sudo \"$TARGET\" --install-udev"

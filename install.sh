#!/bin/sh
# Install nowifi and prepare supported offline tools while internet is available.
set -eu

INSTALL_DIR=${NOWIFI_INSTALL_DIR:-"$HOME/.local/bin"}
ASSUME_YES=0
DRY_RUN=0
OFFLINE_BUNDLE=
PASSWORD_FILE=
MACAPP=

usage() {
    cat <<'EOF'
Usage: install.sh [--yes] [--dry-run] [--offline-bundle FILE] [--password-file FILE] [--install-dir DIR]

Installs the verified nowifi release and prepares supported third-party tools.
The default is an interactive plan followed by confirmation. Password data is
limited to built-in candidates unless --password-file names a local file.
Wireless adapter drivers and monitor-mode/injection support remain hardware-
and OS-specific; this installer does not claim universal driver support.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --offline-bundle)
            [ "$#" -ge 2 ] || { echo "--offline-bundle requires a file path" >&2; exit 2; }
            OFFLINE_BUNDLE=$2
            shift
            ;;
        --password-file)
            [ "$#" -ge 2 ] || { echo "--password-file requires a local file path" >&2; exit 2; }
            PASSWORD_FILE=$2
            shift
            ;;
        --install-dir)
            [ "$#" -ge 2 ] || { echo "--install-dir requires a directory" >&2; exit 2; }
            INSTALL_DIR=$2
            shift
            ;;
        --help|-h) usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

case "$(uname -s):$(uname -m)" in
    Darwin:arm64) PLATFORM=darwin-arm64 ;;
    Darwin:x86_64) PLATFORM=darwin-amd64 ;;
    Linux:aarch64|Linux:arm64) PLATFORM=linux-arm64 ;;
    Linux:x86_64|Linux:amd64) PLATFORM=linux-amd64 ;;
    *) echo "unsupported platform: $(uname -s) $(uname -m); nowifi and third-party tools cannot be installed by this script" >&2; exit 1 ;;
esac

BINARY=$INSTALL_DIR/nowifi
cat <<EOF
nowifi online installation plan:
  binary:          $BINARY (verified release for $PLATFORM)
  system tools:    Homebrew on macOS; apt, dnf, or pacman on Linux
  direct tools:    chisel, hysteria, cloudflared (checksum-verified downloads)
  password data:   ${PASSWORD_FILE:-built-in candidates only; no corpus download}
  offline bundle:  ${OFFLINE_BUNDLE:-not requested}
  drivers:         hardware/OS dependent; no universal adapter-driver installation
EOF
if [ "$(uname -s)" = Darwin ]; then
    MACAPP=$HOME/Applications/Nowifi.app
    echo "  macOS app:       $MACAPP"
    echo "  permissions:     optional fixed helper with administrator approval"
fi

if [ "$DRY_RUN" -eq 1 ]; then
    echo "Dry run: no downloads, package installation, files, or permissions were changed."
    exit 0
fi

if [ "$ASSUME_YES" -ne 1 ]; then
    if [ ! -r /dev/tty ]; then
        echo "interactive confirmation unavailable; rerun with --yes or --dry-run" >&2
        exit 1
    fi
    printf "Proceed with this online installation? [y/N] " > /dev/tty
    IFS= read -r answer < /dev/tty
    case "$answer" in y|Y|yes|YES|Yes) ;; *) echo "Installation cancelled; nothing was changed." >&2; exit 1 ;; esac
fi

for command in curl tar; do
    command -v "$command" >/dev/null 2>&1 || { echo "missing required installer command: $command" >&2; exit 1; }
done
if [ -n "$PASSWORD_FILE" ] && [ ! -f "$PASSWORD_FILE" ]; then
    echo "local password file does not exist or is not regular: $PASSWORD_FILE" >&2
    exit 1
fi

TMPDIR_INSTALL=$(mktemp -d "${TMPDIR:-/tmp}/nowifi-install.XXXXXX")
trap 'rm -rf "$TMPDIR_INSTALL"' EXIT HUP INT TERM
ARCHIVE=nowifi-$PLATFORM.tar.gz
BASE_URL=https://github.com/MikkoParkkola/nowifi/releases/latest/download
curl --fail --location --proto '=https' --tlsv1.2 "$BASE_URL/$ARCHIVE" -o "$TMPDIR_INSTALL/$ARCHIVE"
curl --fail --location --proto '=https' --tlsv1.2 "$BASE_URL/checksums.sha256" -o "$TMPDIR_INSTALL/checksums.sha256"
EXPECTED=$(awk -v archive="$ARCHIVE" '$2 == archive { print $1 }' "$TMPDIR_INSTALL/checksums.sha256")
[ -n "$EXPECTED" ] || { echo "release checksum is missing for $ARCHIVE" >&2; exit 1; }
if command -v shasum >/dev/null 2>&1; then
    ACTUAL=$(shasum -a 256 "$TMPDIR_INSTALL/$ARCHIVE" | awk '{print $1}')
else
    ACTUAL=$(sha256sum "$TMPDIR_INSTALL/$ARCHIVE" | awk '{print $1}')
fi
[ "$ACTUAL" = "$EXPECTED" ] || { echo "release checksum mismatch for $ARCHIVE" >&2; exit 1; }

mkdir "$TMPDIR_INSTALL/extracted"
tar -xzf "$TMPDIR_INSTALL/$ARCHIVE" -C "$TMPDIR_INSTALL/extracted"
RELEASE_BINARY=$TMPDIR_INSTALL/extracted/nowifi-$PLATFORM
[ -f "$RELEASE_BINARY" ] || { echo "release archive did not contain nowifi-$PLATFORM" >&2; exit 1; }
mkdir -p "$INSTALL_DIR"
chmod 0755 "$RELEASE_BINARY"
install -m 0755 "$RELEASE_BINARY" "$BINARY"

if [ -n "$MACAPP" ]; then
    RELEASE_HELPER=$TMPDIR_INSTALL/extracted/nowifi-helper-$PLATFORM
    [ -f "$RELEASE_HELPER" ] || { echo "macOS release did not contain its fixed helper" >&2; exit 1; }
    mkdir -p "$MACAPP/Contents/MacOS"
    install -m 0755 "$RELEASE_BINARY" "$MACAPP/Contents/MacOS/nowifi-core"
    install -m 0755 "$RELEASE_HELPER" "$MACAPP/Contents/MacOS/nowifi-helper"
    cat > "$MACAPP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Nowifi</string>
<key>CFBundleDisplayName</key><string>Nowifi</string>
<key>CFBundleIdentifier</key><string>io.github.mikkoparkkola.nowifi</string>
<key>CFBundleVersion</key><string>0.17.0</string>
<key>CFBundleShortVersionString</key><string>0.17.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>Nowifi</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
EOF
    cat > "$MACAPP/Contents/MacOS/Nowifi" <<'EOF'
#!/bin/sh
exec "$(dirname "$0")/nowifi-core" menubar
EOF
    chmod 0755 "$MACAPP/Contents/MacOS/Nowifi"
fi

set -- "$BINARY" tools install --all --yes
if [ -n "$OFFLINE_BUNDLE" ]; then
    set -- "$@" --offline-bundle "$OFFLINE_BUNDLE"
fi
if [ -n "$PASSWORD_FILE" ]; then
    set -- "$@" --password-file "$PASSWORD_FILE"
fi
"$@"

if [ -n "$MACAPP" ]; then
    echo "nowifi app installed at $MACAPP"
    if [ -r /dev/tty ]; then
        printf "Install the fixed network helper with administrator approval now? [y/N] " > /dev/tty
        IFS= read -r helper_answer < /dev/tty
        case "$helper_answer" in
            y|Y|yes|YES|Yes) sudo "$BINARY" privilege install ;;
            *) echo "Helper setup skipped; approve it later from the app or run: sudo $BINARY privilege install" ;;
        esac
    else
        echo "Approve the helper later from the app or run: sudo $BINARY privilege install"
    fi
fi

echo "nowifi installed at $BINARY"
echo "Installed tool locations:"
"$BINARY" tools check --json

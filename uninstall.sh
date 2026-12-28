#!/bin/sh
# Remove the nowifi binary and nowifi-managed downloaded tools.
set -eu

INSTALL_DIR=${NOWIFI_INSTALL_DIR:-"$HOME/.local/bin"}
ASSUME_YES=0
DRY_RUN=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes|-y) ASSUME_YES=1 ;;
        --dry-run) DRY_RUN=1 ;;
        --install-dir)
            [ "$#" -ge 2 ] || { echo "--install-dir requires a directory" >&2; exit 2; }
            INSTALL_DIR=$2
            shift
            ;;
        --help|-h)
            echo "Usage: uninstall.sh [--yes] [--dry-run] [--install-dir DIR]"
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
    shift
done

BINARY=$INSTALL_DIR/nowifi
TOOL_DIR=$HOME/.nowifi/bin
MACAPP=$HOME/Applications/Nowifi.app
cat <<EOF
Uninstall plan:
  remove binary:          $BINARY
  remove managed tools:   $TOOL_DIR (known nowifi downloads/links only)
  preserve:               configuration, local password data, and system packages
EOF
if [ "$(uname -s)" = Darwin ]; then
    echo "  remove macOS app:     $MACAPP"
    echo "  helper removal:      offered separately with administrator approval"
fi
if [ "$DRY_RUN" -eq 1 ]; then
    echo "Dry run: nothing was removed."
    exit 0
fi
if [ "$ASSUME_YES" -ne 1 ]; then
    if [ ! -r /dev/tty ]; then
        echo "interactive confirmation unavailable; rerun with --yes or --dry-run" >&2
        exit 1
    fi
    printf "Proceed with uninstall? [y/N] " > /dev/tty
    IFS= read -r answer < /dev/tty
    case "$answer" in y|Y|yes|YES|Yes) ;; *) echo "Uninstall cancelled." >&2; exit 1 ;; esac
fi

if [ "$(uname -s)" = Darwin ] && [ -x "$BINARY" ] && "$BINARY" privilege status >/dev/null 2>&1; then
    if [ "$(id -u)" -eq 0 ]; then
        "$BINARY" privilege uninstall
    elif [ -r /dev/tty ]; then
        printf "Remove the privileged helper with administrator approval? [y/N] " > /dev/tty
        IFS= read -r helper_answer < /dev/tty
        case "$helper_answer" in
            y|Y|yes|YES|Yes) sudo "$BINARY" privilege uninstall ;;
            *) echo "Helper preserved; remove it later with: sudo $BINARY privilege uninstall" ;;
        esac
    else
        echo "Helper preserved; remove it later with: sudo $BINARY privilege uninstall"
    fi
fi
rm -rf "$MACAPP"
rm -f "$BINARY"
for tool in chisel hysteria cloudflared aircrack-ng hashcat hcxpcapngtool hcxdumptool reaver bully iodine hans dnscrypt-proxy; do
    rm -f "$TOOL_DIR/$tool"
done
rmdir "$TOOL_DIR" 2>/dev/null || true
echo "Removed nowifi and its managed tool links/downloads. User data and shared system packages were preserved."

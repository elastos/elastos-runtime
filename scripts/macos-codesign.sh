#!/usr/bin/env bash
set -euo pipefail

# Sign macOS Mach-O binaries with Apple Developer ID before release hashing.
# When ELASTOS_MACOS_SIGN_IDENTITY is empty:
#   - if ELASTOS_MACOS_SIGN_REQUIRED=1, fail closed
#   - otherwise leave binaries untouched (unsigned/local dev mode)

CODESIGN_BIN="${ELASTOS_CODESIGN_BIN:-/usr/bin/codesign}"
IDENTITY="${ELASTOS_MACOS_SIGN_IDENTITY:-}"
KEYCHAIN="${ELASTOS_MACOS_SIGN_KEYCHAIN:-}"
REQUIRED="${ELASTOS_MACOS_SIGN_REQUIRED:-0}"
ENTITLEMENTS=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --entitlements)
            [[ $# -ge 2 ]] || { echo "missing --entitlements path" >&2; exit 2; }
            ENTITLEMENTS="$2"
            shift 2
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "unknown option: $1" >&2
            exit 2
            ;;
        *)
            break
            ;;
    esac
done

[[ $# -ge 1 ]] || { echo "usage: $0 [--entitlements <plist>] <binary>..." >&2; exit 2; }

for binary in "$@"; do
    if [[ ! -f "$binary" || -L "$binary" ]]; then
        echo "not a regular file: ${binary}" >&2
        exit 1
    fi
done

if [[ -z "$IDENTITY" ]]; then
    if [[ "$REQUIRED" == "1" ]]; then
        echo "macOS Developer ID signing is required (ELASTOS_MACOS_SIGN_IDENTITY is empty)" >&2
        exit 1
    fi
    exit 0
fi

[[ -x "$CODESIGN_BIN" ]] || { echo "codesign binary not executable: ${CODESIGN_BIN}" >&2; exit 1; }
if [[ -n "$ENTITLEMENTS" && ! -f "$ENTITLEMENTS" ]]; then
    echo "missing entitlements file: ${ENTITLEMENTS}" >&2
    exit 1
fi

for binary in "$@"; do
    chmod 0755 "$binary"
    args=(--force --options runtime --timestamp --sign "$IDENTITY")
    if [[ -n "$KEYCHAIN" ]]; then
        args+=(--keychain "$KEYCHAIN")
    fi
    if [[ -n "$ENTITLEMENTS" ]]; then
        args+=(--entitlements "$ENTITLEMENTS")
    fi
    "$CODESIGN_BIN" "${args[@]}" "$binary"
    "$CODESIGN_BIN" --verify --strict --verbose=2 "$binary"
    if [[ -n "$ENTITLEMENTS" ]] && grep -q "com.apple.security.virtualization" "$ENTITLEMENTS"; then
        if ! "$CODESIGN_BIN" -d --entitlements :- "$binary" 2>/dev/null | grep "com.apple.security.virtualization" >/dev/null; then
            echo "signed binary lost com.apple.security.virtualization: ${binary}" >&2
            exit 1
        fi
    fi
done

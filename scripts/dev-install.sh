#!/usr/bin/env bash
# dev-install: build this fork and atomically (re)install the binary you're actually RUNNING —
# so you never test a stale copy again. The stale-binary trap has three parts, and this closes
# all three:
#   1. build output (target/release/rustdesk) != run location (.app bundle / ~/.local/bin),
#   2. a live process keeps the OLD on-disk image mapped until it exits,
#   3. a supervisor (macOS LaunchAgent / systemd user service) relaunches the OLD file.
# So: build → STOP the app + its supervisor + wait for the table to clear → swap the run-location
# binary → verify hash → (macOS) sign the bundle with the stable certificate → relaunch. One command, on either machine.
#
# First, on a machine that may be behind: scripts/pull-deps.sh (this repo, its siblings, the hbb_common pin).
#
# Usage:  scripts/dev-install.sh            (build + install + relaunch)
#         scripts/dev-install.sh --no-build (install the existing target/release build)
set -euo pipefail
cd "$(dirname "$0")/.."

FEATURES="inline,fgtw,fluor-viewer,linux-pkg-config"
OS="$(uname)"
BUILT="$(pwd)/target/release/rustdesk"

sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

if [ "${1:-}" != "--no-build" ]; then
    # The UI (.tis/.css/.html) is compiled in from src/ui/inline.rs, which is generated and untracked: without this a pulled UI change builds as the OLD UI (or a blank window). Same step deploy.sh runs.
    echo "▶ inlining the UI…"
    python3 res/inline-sciter.py >/dev/null
    echo "▶ building (fast dev profile: no LTO)…"
    # CXXFLAGS=-include cstdint is pinned in .cargo/config.toml, so a bare build already works.
    CARGO_PROFILE_RELEASE_LTO=false \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    CARGO_PROFILE_RELEASE_OPT_LEVEL=2 \
        cargo build --release --features "$FEATURES"
fi
[ -f "$BUILT" ] || { echo "✗ no build at $BUILT"; exit 1; }
BUILT_HASH="$(sha "$BUILT")"

# Poll for an empty process table, up to <secs>. Returns 0 the moment it is clear.
wait_gone() {
    local n=$(( $1 * 2 ))
    for _ in $(seq 1 "$n"); do
        pgrep -x rustdesk >/dev/null 2>&1 || return 0
        sleep 0.5
    done
    ! pgrep -x rustdesk >/dev/null 2>&1
}

echo "▶ stopping any running / supervised RustDesk…"
if [ "$OS" = "Darwin" ]; then
    osascript -e 'tell application "RustDesk" to quit' 2>/dev/null || true
    launchctl bootout "gui/$(id -u)/com.nickspiker.rustdesk" 2>/dev/null || true
    launchctl remove com.nickspiker.rustdesk 2>/dev/null || true
else
    systemctl --user stop rustdesk-fgtw.service 2>/dev/null || true
fi
# Let the graceful stop above actually finish before escalating. RustDesk flushes
# RustDesk.toml and fgtw_auth.vsf (enroll state, identity seed, cached member set) on exit;
# killing it mid-write is how that state gets truncated, and a half-written fgtw_auth.vsf
# looks exactly like the fleet failures this script exists to stop chasing. Escalate only
# if it ignores us, and say so when we do.
if ! wait_gone 6; then
    echo "  …still up after the graceful stop; sending SIGTERM"
    pkill -x rustdesk 2>/dev/null || true
    pkill -f "rustdesk --" 2>/dev/null || true
    if ! wait_gone 5; then
        echo "  …still up; sending SIGKILL — on-disk state may not have flushed"
        pkill -9 -x rustdesk 2>/dev/null || true
        pkill -9 -f "rustdesk --" 2>/dev/null || true
        wait_gone 3 || true
    fi
fi
if pgrep -x rustdesk >/dev/null 2>&1; then
    echo "✗ rustdesk keeps respawning — a supervisor is still up. Investigate, don't install stale:"
    pgrep -alx rustdesk || true
    exit 1
fi

echo "▶ installing $BUILT_HASH into the run location…"
if [ "$OS" = "Darwin" ]; then
    APP="$HOME/Applications/RustDesk.app"; [ -d "$APP" ] || APP="/Applications/RustDesk.app"
    DEST="$APP/Contents/MacOS/rustdesk"
    [ -d "$(dirname "$DEST")" ] || { echo "✗ no app bundle at $APP — run installers/install-release.sh once to create it"; exit 1; }
    cp -f "$BUILT" "$DEST"
    xattr -c "$DEST" 2>/dev/null || true
else
    DEST="$HOME/.local/bin/rustdesk"
    mkdir -p "$(dirname "$DEST")"
    cp -f "$BUILT" "$DEST"
    command -v restorecon >/dev/null 2>&1 && restorecon "$DEST" 2>/dev/null || true
fi

# The run location must now be byte-identical to what we built — no silent no-op copy.
[ "$(sha "$DEST")" = "$BUILT_HASH" ] || { echo "✗ installed hash != build hash — copy didn't take"; exit 1; }
echo "✓ run location matches build: $BUILT_HASH"

# macOS: sign the WHOLE bundle with the one stable certificate, so the privacy grants stick.
# The linker gives each build an ad-hoc signature — no certificate, only the binary's own hash — and macOS keys Screen Recording, Accessibility and Input Monitoring to that hash when there is no signer, so every rebuild was a new app and asked for all of them again (Nick, 2026-12-22). Photon hit the same on 2026-12-07.
# Signed with a certificate, the designated requirement is `identifier "com.nickspiker.rustdesk" and certificate root = <cert>`: the same for every build. The certificate is the self-signed code-signing one Photon's Mac builds already use (photon-macos-codesign, CN=FGTW Photon) — the bundle id keeps RustDesk's grants apart from Photon's. It is looked for where Photon's scripts/lib/sign.sh looks.
# rcodesign reads only a PKCS#8 key, and the key file is SEC1: given it as it is, rcodesign ignores it and signs AD-HOC with exit 0. So the key is converted into a private file that lives for this one call, and the signature is READ BACK — an ad-hoc result fails the install.
# No hardened runtime: a dev build has no use for it, and its library validation could refuse the Sciter dylib, which this certificate did not sign as a team.
sign_bundle() {
    local app="$1" cert="" d key info
    for d in /mnt/Harbor/Code/keys /mnt/Chiton/MEGA/Code/keys "$HOME/MEGA/code/keys" "$HOME/Code/keys"; do
        [ -f "$d/photon-macos-codesign.crt" ] && [ -f "$d/photon-macos-codesign.key" ] && { cert="$d/photon-macos-codesign"; break; }
    done
    if [ -z "$cert" ]; then
        echo "⚠ no photon-macos-codesign certificate found (looked in ~/Code/keys and the MEGA/Harbor key dirs) — the bundle stays AD-HOC and macOS will ask for every permission again"
        return 0
    fi
    command -v rcodesign >/dev/null || { echo "✗ rcodesign is not installed (cargo install apple-codesign) — without it macOS asks for every permission again"; return 1; }
    command -v openssl >/dev/null || { echo "✗ openssl is not installed (it converts the signing key for rcodesign)"; return 1; }
    key=$(umask 077 && mktemp "${TMPDIR:-/tmp}/rustdesk-codesign.XXXXXX") || { echo "✗ no private file for the converted key"; return 1; }
    trap 'rm -f "$key"; trap - RETURN' RETURN
    openssl pkcs8 -topk8 -nocrypt -in "$cert.key" -out "$key" 2>/dev/null || { echo "✗ $cert.key would not convert to PKCS#8"; return 1; }
    rcodesign sign --pem-file "$cert.crt" --pem-file "$key" --timestamp-url none "$app" >/dev/null 2>&1 || { echo "✗ rcodesign failed on $app"; return 1; }
    info=$(rcodesign print-signature-info "$app/Contents/MacOS/rustdesk" 2>&1)
    if echo "$info" | grep -q "ADHOC" || ! echo "$info" | grep -q "subject: CN=FGTW Photon" || ! echo "$info" | grep -q 'identifier "com.nickspiker.rustdesk"'; then
        echo "✗ $app came out ad-hoc, or without the certificate or the bundle id — macOS would ask for every permission again"
        return 1
    fi
    echo "✓ bundle signed: identifier com.nickspiker.rustdesk, certificate CN=FGTW Photon (not ad-hoc) — grants carry across rebuilds"
}
if [ "$OS" = "Darwin" ]; then
    sign_bundle "$APP" || exit 1
fi

# The UI runtime is dlopen'd, not linked: a byte-perfect binary with no Sciter beside it
# starts and then dies at the first window. Warn rather than fail — src/ui.rs also searches
# system prefixes on Linux, so absence here is suspicious, not conclusive.
if [ "$OS" = "Darwin" ]; then SCITER="libsciter.dylib"; else SCITER="libsciter-gtk.so"; fi
if [ ! -e "$(dirname "$DEST")/$SCITER" ] && [ ! -e "/usr/share/rustdesk/$SCITER" ]; then
    echo "⚠ $SCITER not found next to $DEST (nor in /usr/share/rustdesk)."
    echo "  The binary is current, but the UI may not start. Run installers/install-release.sh"
    echo "  once to place the Sciter runtime — dev-install.sh only swaps the binary."
fi

echo "▶ relaunching…"
if [ "$OS" = "Darwin" ]; then
    open "$APP"
else
    if systemctl --user cat rustdesk-fgtw.service >/dev/null 2>&1; then
        systemctl --user start rustdesk-fgtw.service
    else
        DISPLAY="${DISPLAY:-:0}" nohup "$DEST" --service >/dev/null 2>&1 &
    fi
fi
if [ "$OS" = "Darwin" ]; then
    echo "✓ done — you are running the fresh build ($BUILT_HASH before signing). No stale copy."
else
    echo "✓ done — you are running the fresh build ($BUILT_HASH). No stale copy."
fi

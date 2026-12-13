#!/bin/bash
# Build vindex-agent-<version>-<revision>.msi on Linux:
#   1. Cross-compile the Windows agent from this tree (MinGW-w64 in Docker)
#   2. Snapshot PE hardening/resources and archive unstripped debug symbols indexed by stripped SHA-256
#   3. Strip compiled PEs with i686-w64-mingw32-strip --strip-unneeded (38.4 MB -> ~6-8 MB)
#   4. Verify DllCharacteristics (DYNAMIC_BASE/NX_COMPAT via PE header + objdump -p) and .rsrc intact
#   5. Optional Authenticode signing of PEs + .ps1 OUTSIDE Docker/Wine (keys never enter containers)
#   6. Link MSI + CAB with WiX 3.14 under Wine and run MSI table leak/sequence gate
#   7. Optional Authenticode signing of final MSI OUTSIDE Docker/Wine + signature state verification
#   8. Emit SHA-256 + SHA-512 checksums and release manifest JSON
#
# Copyright (C) Viktrix Cyber Limited.
#
# Usage: build-windows-msi.sh <work-dir> <output-dir> [jobs]
#
# Optional environment variables:
#   SKIP_COMPILE=1            Reuse existing <work-dir>/vindex-agent-<ver>-<rev>-win-compiled.zip
#   VINDEX_REVISION=<n>       Override MSI revision number (default: 8)
#   VINDEX_WPK_ROOT_PEM=<pem> Path to Vindex WPK Root CA PEM bundle (defaults to etc/wpk_root.pem)
#   IMAGE_TRUST_CHECKS=1      Trust verification level (1 = warn-only default for -2; 2 = enforce)
#   VINDEX_CA_NAME=<CN>       Override compiled-in root CA CN (for Viktrix EV cert)
#   VINDEX_SIGN_PE_HOOK=<cmd> Host executable invoked as `<cmd> <unpacked-src-root>` to sign PEs & .ps1
#   VINDEX_SIGN_MSI_HOOK=<cmd> Host executable invoked as `<cmd> <msi-path>` to sign final MSI
#   VINDEX_SIGN_CERT=<pkcs12> Optional host osslsigncode PKCS#12 cert path (outside Docker/Wine)
#   VINDEX_SIGN_PASS_FILE=<f> File containing PKCS#12 password for osslsigncode (never logged)
#   VINDEX_SIGN_TSA=<url>     RFC 3161 TSA URL (default: http://timestamp.digicert.com)
#   VINDEX_REQUIRE_SIGNED=1   Fail the build if any PE, .ps1, or the final MSI is unsigned
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
WORK="$(mkdir -p "${1:?work dir}" && cd "$1" && pwd)"
OUT="$(mkdir -p "${2:?output dir}" && cd "$2" && pwd)"
JOBS="${3:-4}"
VERSION="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$REPO/VERSION.json")"
REVISION="${VINDEX_REVISION:-8}"
if [[ ! "$REVISION" =~ ^[0-9]+$ ]]; then
    echo "error: VINDEX_REVISION must be a non-negative integer (got: $REVISION)" >&2
    exit 1
fi
MSI_PRODUCT_VERSION="${VERSION}.${REVISION}"
MSI="vindex-agent-${VERSION}-${REVISION}.msi"
ZIP="vindex-agent-${VERSION}-${REVISION}-win-compiled.zip"
DEBUG_TAR="vindex-agent-${VERSION}-${REVISION}-win-debug-symbols.tar.xz"
MANIFEST="vindex-agent-${VERSION}-${REVISION}-checksums.json"
VERIFY_PY="$HERE/verify_pe_and_msi.py"
WPK_TOOL="$REPO/packages/vindex/tools/vindex_wpk.py"
WPK_ROOT_PEM="${VINDEX_WPK_ROOT_PEM:-$REPO/etc/wpk_root.pem}"
TRUST_CHECKS="${IMAGE_TRUST_CHECKS:-1}"
TSA_URL="${VINDEX_SIGN_TSA:-http://timestamp.digicert.com}"
# Fail closed if WPK Root CA bundle is missing, invalid, or still trusts upstream CN=Wazuh CA.
python3 "$WPK_TOOL" verify-wpk-roots "$WPK_ROOT_PEM" >/dev/null || {
    echo "error: invalid Vindex WPK Root CA bundle ($WPK_ROOT_PEM); pass VINDEX_WPK_ROOT_PEM=<path> or install Vindex roots in etc/wpk_root.pem" >&2
    exit 1
}
# The checksums manifest names the commit the artefacts were built from, so the
# tree must be exactly that commit: refuse uncommitted or untracked changes.
if [[ -n "$(git -C "$REPO" status --porcelain 2>/dev/null)" ]]; then
    echo "refusing to build: $REPO has uncommitted changes; commit them first" >&2
    git -C "$REPO" status --short >&2
    exit 1
fi
GIT_COMMIT="$(git -C "$REPO" rev-parse --short=12 HEAD)"

# 1. Cross-compile (upstream builder: mingw-w64 in Docker).
if [[ "${SKIP_COMPILE:-0}" != "1" || ! -f "$WORK/$ZIP" ]]; then
    COMPILE_ARGS=(--sources "$REPO" -o "$ZIP" -j "$JOBS" -s "$WORK" -t "$TRUST_CHECKS")
    if [[ -n "${VINDEX_CA_NAME:-}" ]]; then
        COMPILE_ARGS+=(-c "$VINDEX_CA_NAME")
    fi
    (cd "$REPO/packages/windows" && bash generate_compiled_windows_agent.sh "${COMPILE_ARGS[@]}")
else
    echo "SKIP_COMPILE=1: reusing $WORK/$ZIP"
fi

# 2. Unpack the compiled tree.
rm -rf "$WORK/tree" "$WORK/debug-stage" "$WORK/pe-pre-strip.json" "$WORK/sig-status.json"
mkdir -p "$WORK/tree" "$WORK/debug-stage"
(cd "$WORK/tree" && unzip -q "$WORK/$ZIP")
SRC="$WORK/tree/wazuh-local-src"
# A reused zip (SKIP_COMPILE=1) carries the installer sources of the build that made it.
# Overwrite the tracked installer sources (WiX, scripts, Vindex assets, WPK roots) with HEAD's,
# then install the validated WPK Root CA bundle and apply any VINDEX_REVISION override.
git -C "$REPO" archive HEAD -- src/win32 packages/vindex etc/wpk_root.pem | tar -x -C "$SRC"
install -m 0644 "$WPK_ROOT_PEM" "$SRC/etc/wpk_root.pem"
python3 - "$SRC/src/win32/wazuh-installer.wxs" "$MSI_PRODUCT_VERSION" <<'PYEOF'
import re, sys
from pathlib import Path
wxs = Path(sys.argv[1])
ver = sys.argv[2]
text = wxs.read_text(encoding="utf-8")
updated, count = re.subn(r'(<Product\b[^>]*\bVersion=")[^"]+(")', rf'\g<1>{ver}\2', text, count=1)
if count != 1:
    sys.exit("error: failed to update Product Version in wazuh-installer.wxs")
wxs.write_text(updated, encoding="utf-8")
PYEOF

# 3. Snapshot pre-strip PE metadata & stage unstripped debug binaries BEFORE stripping.
python3 "$VERIFY_PY" pe-snapshot "$SRC" "$WORK/pe-pre-strip.json"

python3 - "$SRC" "$WORK/pe-pre-strip.json" "$WORK/debug-stage" <<'PYEOF'
import json, shutil, sys
from pathlib import Path

src_root = Path(sys.argv[1])
pre = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
stage = Path(sys.argv[3])
for rel in sorted(pre):
    src = src_root / rel
    dst = stage / "unstripped" / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
print(f"staged {len(pre)} unstripped binaries for split debug archive")
PYEOF

# 4. Strip every shipped Windows PE (exact list from wazuh-installer.wxs, incl. depth-5 DLLs
#    dbsync.dll/rsync.dll/syscollector.dll; never touches SimpleSC/nsProcess).
python3 -c 'import json,sys; print("\n".join(sorted(json.load(open(sys.argv[1])))))' "$WORK/pe-pre-strip.json" > "$WORK/pe-list.txt"
STRIP_CMD='while IFS= read -r rel; do [ -n "$rel" ] && i686-w64-mingw32-strip --strip-unneeded "$rel"; done < /work/pe-list.txt'
if command -v i686-w64-mingw32-strip >/dev/null 2>&1; then
    while IFS= read -r rel; do
        [ -n "$rel" ] && i686-w64-mingw32-strip --strip-unneeded "$SRC/$rel"
    done < "$WORK/pe-list.txt"
else
    docker run --rm --entrypoint /bin/bash -v "$SRC:/src" -v "$WORK:/work:ro" -w /src compile_windows_agent:latest -c "$STRIP_CMD"
fi

# 5. Verify DllCharacteristics (ASLR/DEP), non-debug sections, Export Directory & PE resources survived strip.
python3 "$VERIFY_PY" pe-verify-post-strip "$SRC" "$WORK/pe-pre-strip.json" "$WORK/debug-stage" "$WORK/debug-stage/debug-manifest.json"

# 6. Optional Authenticode signing of PEs + .ps1 OUTSIDE Docker/Wine (NEVER pass certs into containers).
if [[ -n "${VINDEX_SIGN_PE_HOOK:-}" ]]; then
    echo "invoking host PE/PS1 signing hook outside Docker/Wine..."
    "$VINDEX_SIGN_PE_HOOK" "$SRC"
elif [[ -n "${VINDEX_SIGN_CERT:-}" ]]; then
    if ! command -v osslsigncode >/dev/null 2>&1; then
        echo "error: VINDEX_SIGN_CERT is set but osslsigncode is not installed on host" >&2
        exit 1
    fi
    SIGN_ARGS=(-pkcs12 "$VINDEX_SIGN_CERT" -h sha256 -ts "$TSA_URL")
    if [[ -n "${VINDEX_SIGN_PASS_FILE:-}" ]]; then
        SIGN_ARGS+=(-readpass "$VINDEX_SIGN_PASS_FILE")
    fi
    while IFS= read -r rel; do
        target="$SRC/$rel"
        tmp_signed="${target}.signed"
        osslsigncode sign "${SIGN_ARGS[@]}" -in "$target" -out "$tmp_signed" >/dev/null
        mv -f "$tmp_signed" "$target"
    done < <(python3 -c 'import json,sys; print("\n".join(sorted(json.load(open(sys.argv[1])))))' "$WORK/pe-pre-strip.json")
    echo "signed all shipped PEs on host via osslsigncode (note: .ps1 scripts still require Windows Set-AuthenticodeSignature/signtool)"
else
    echo "NOTE: no host signing hook/cert configured (VINDEX_SIGN_PE_HOOK / VINDEX_SIGN_CERT unset); building UNSIGNED test artifacts"
fi

# 6b. Record final post-signing shipped_sha256 in debug-manifest.json and pack split debug archive
#     so crash/CallTrace triage maps both stripped and Authenticode-signed PEs back to unstripped symbols.
python3 "$VERIFY_PY" pe-index-shipped "$SRC" "$WORK/debug-stage/debug-manifest.json"
tar -C "$WORK/debug-stage" -cJf "$OUT/$DEBUG_TAR" .
echo "archived split debug symbols -> $OUT/$DEBUG_TAR ($(stat -c%s "$OUT/$DEBUG_TAR") bytes)"

# 7. Link MSI + CAB inside vindex-msi-builder:wix314 and run MSI table leak/sequence gate.
docker build -q -t vindex-msi-builder:wix314 "$HERE/msi-builder" >/dev/null
docker run --rm -v "$SRC:/src" vindex-msi-builder:wix314 /src/src/win32 "$MSI" "$MSI_PRODUCT_VERSION"
cp "$SRC/src/win32/$MSI" "$OUT/$MSI"

# 8. Optional Authenticode signing of final MSI OUTSIDE Docker/Wine.
if [[ -n "${VINDEX_SIGN_MSI_HOOK:-}" ]]; then
    echo "invoking host MSI signing hook outside Docker/Wine..."
    "$VINDEX_SIGN_MSI_HOOK" "$OUT/$MSI"
elif [[ -n "${VINDEX_SIGN_CERT:-}" ]]; then
    SIGN_ARGS=(-pkcs12 "$VINDEX_SIGN_CERT" -h sha256 -ts "$TSA_URL" -n "Vindex Agent ${VERSION}-${REVISION}")
    if [[ -n "${VINDEX_SIGN_PASS_FILE:-}" ]]; then
        SIGN_ARGS+=(-readpass "$VINDEX_SIGN_PASS_FILE")
    fi
    tmp_msi="$OUT/${MSI}.signed"
    osslsigncode sign "${SIGN_ARGS[@]}" -in "$OUT/$MSI" -out "$tmp_msi" >/dev/null
    mv -f "$tmp_msi" "$OUT/$MSI"
fi

# 9. Verify Authenticode signed vs unsigned state cleanly.
SIG_CHECK_ARGS=("$SRC" "$OUT/$MSI" --out-json "$WORK/sig-status.json")
if [[ "${VINDEX_REQUIRE_SIGNED:-0}" == "1" ]]; then
    SIG_CHECK_ARGS+=(--require-signed)
fi
python3 "$VERIFY_PY" check-signatures "${SIG_CHECK_ARGS[@]}"

# 10. Emit SHA-256 + SHA-512 checksums and full JSON release manifest.
(
    cd "$OUT"
    sha256sum "$MSI" > "$MSI.sha256"
    sha512sum "$MSI" > "$MSI.sha512"
    sha256sum "$DEBUG_TAR" > "$DEBUG_TAR.sha256"
    sha512sum "$DEBUG_TAR" > "$DEBUG_TAR.sha512"
)
python3 "$VERIFY_PY" emit-manifest \
    "$OUT/$MSI" \
    "$OUT/$DEBUG_TAR" \
    "$WORK/debug-stage/debug-manifest.json" \
    "$WORK/sig-status.json" \
    "$GIT_COMMIT" \
    "$VERSION" \
    "$REVISION" \
    "$OUT/$MANIFEST" \
    --src-root "$SRC"

echo "built $OUT/$MSI ($(stat -c%s "$OUT/$MSI") bytes)"

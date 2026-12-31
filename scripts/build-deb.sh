#!/usr/bin/env bash
# Build an installable Debian package for Yata Guard.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd -P)"

PACKAGE="yata-guard"
MAINTAINER="Elijah Brilliantforous Abu <Legendary-Brilliantforous@users.noreply.github.com>"
HOMEPAGE="https://github.com/Legendary-Brilliantforous/YATAGUARD"
DEPENDS="libc6 (>= 2.34), libgcc-s1, libfontconfig1, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxrender1, libxi6, libegl1, libgl1, libwayland-client0, libwayland-egl1, libxkbcommon0, libxkbcommon-x11-0"
RECOMMENDS="pkexec | policykit-1, sudo"

usage() {
    cat <<'EOF'
Usage: scripts/build-deb.sh [OPTIONS]

Build release binaries (unless --skip-build) and create an installable
Debian package for Yata Guard in dist/.

Options:
  --skip-build       Reuse existing target/release binaries
  --output DIR       Write the .deb package to DIR (default: dist/)
  --arch ARCH        Override the host architecture from dpkg
  -h, --help         Show this help

Output:
  <output-dir>/yata-guard_<version>_<arch>.deb
EOF
}

die() {
    echo "build-deb: error: $*" >&2
    exit 1
}

SKIP_BUILD=0
OUTPUT_DIR=""
ARCH_OVERRIDE=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --skip-build)
            SKIP_BUILD=1
            shift
            ;;
        --output)
            [[ $# -ge 2 && -n "${2:-}" ]] || die "--output requires a directory argument"
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --output=*)
            OUTPUT_DIR="${1#--output=}"
            [[ -n "$OUTPUT_DIR" ]] || die "--output requires a directory argument"
            shift
            ;;
        --arch)
            [[ $# -ge 2 && -n "${2:-}" ]] || die "--arch requires an architecture argument"
            ARCH_OVERRIDE="$2"
            shift 2
            ;;
        --arch=*)
            ARCH_OVERRIDE="${1#--arch=}"
            [[ -n "$ARCH_OVERRIDE" ]] || die "--arch requires an architecture argument"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        *)
            die "unknown option: $1 (try --help)"
            ;;
    esac
done
[[ $# -eq 0 ]] || die "unexpected argument: $1"

# Required tools. Packaging itself needs no network access.
for tool in cargo dpkg dpkg-deb md5sum gzip find awk sort xargs date install; do
    command -v "$tool" >/dev/null 2>&1 || die "required tool '$tool' not found in PATH"
done

# Parse [workspace.package] version from Cargo.toml.
VERSION="$(awk '
    /^[[:space:]]*\[/ {
        in_workspace_package = ($0 ~ /^[[:space:]]*\[workspace\.package\][[:space:]]*$/)
        next
    }
    in_workspace_package && $0 ~ /^[[:space:]]*version[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "")
        sub(/[[:space:]]*#.*$/, "")
        gsub(/^[[:space:]]+|[[:space:]]+$/, "")
        print
        exit
    }
' "$ROOT/Cargo.toml")"
VERSION="${VERSION#\"}"; VERSION="${VERSION%\"}"
VERSION="${VERSION#\'}"; VERSION="${VERSION%\'}"
[[ -n "$VERSION" ]] || die "could not parse [workspace.package] version from Cargo.toml"
[[ "$VERSION" =~ ^[0-9][A-Za-z0-9.+~:-]*$ ]] || die "invalid package version parsed from Cargo.toml: $VERSION"

if [[ -n "$ARCH_OVERRIDE" ]]; then
    ARCH="$ARCH_OVERRIDE"
else
    ARCH="$(dpkg --print-architecture)" || die "failed to determine architecture with 'dpkg --print-architecture'"
fi
[[ -n "$ARCH" ]] || die "architecture is empty"
[[ "$ARCH" =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "invalid architecture: $ARCH"

if [[ -z "$OUTPUT_DIR" ]]; then
    OUTPUT_DIR="$ROOT/dist"
fi
mkdir -p -- "$OUTPUT_DIR" || die "could not create output directory: $OUTPUT_DIR"
OUTPUT_DIR="$(cd -- "$OUTPUT_DIR" && pwd -P)"
DEB_FILE="$OUTPUT_DIR/${PACKAGE}_${VERSION}_${ARCH}.deb"

# Required repository assets.
for asset in \
    Cargo.toml \
    README.md \
    LICENSE \
    docs/CHECKS.md \
    docs/REALTIME_SERVICE.md \
    packaging/yata-guard.desktop \
    packaging/yata-guardd.service \
    packaging/copyright \
    packaging/postinst \
    packaging/postrm \
    packaging/icons/yata-guard-256.png \
    packaging/icons/yata-guard-512.png; do
    [[ -f "$ROOT/$asset" ]] || die "required file missing: $asset"
done

cd "$ROOT"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
    echo "==> Building release binaries (cargo build --release --workspace)"
    cargo build --release --workspace
else
    echo "==> Reusing existing target/release binaries (--skip-build)"
fi

GUI_BIN="$ROOT/target/release/yata-guard"
CLI_BIN="$ROOT/target/release/yata-cli"
GUARDD_BIN="$ROOT/target/release/yata-guardd"
[[ -f "$GUI_BIN" && -x "$GUI_BIN" ]] || die "GUI binary missing or not executable: target/release/yata-guard (run without --skip-build first)"
[[ -f "$CLI_BIN" && -x "$CLI_BIN" ]] || die "CLI binary missing or not executable: target/release/yata-cli (run without --skip-build first)"
[[ -f "$GUARDD_BIN" && -x "$GUARDD_BIN" ]] || die "guardd binary missing or not executable: target/release/yata-guardd (run without --skip-build first)"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/yata-guard-deb.XXXXXX")"
cleanup() {
    rm -rf -- "$STAGE"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

echo "==> Staging package tree"
install -d -m 0755 \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/lib/systemd/system" \
    "$STAGE/usr/share/applications" \
    "$STAGE/usr/share/icons/hicolor/256x256/apps" \
    "$STAGE/usr/share/icons/hicolor/512x512/apps" \
    "$STAGE/usr/share/doc/$PACKAGE"

install -m 0755 "$GUI_BIN" "$STAGE/usr/bin/yata-guard"
install -m 0755 "$CLI_BIN" "$STAGE/usr/bin/yata-cli"
install -m 0755 "$GUARDD_BIN" "$STAGE/usr/bin/yata-guardd"

install -m 0644 "$ROOT/packaging/yata-guard.desktop" \
    "$STAGE/usr/share/applications/yata-guard.desktop"
install -m 0644 "$ROOT/packaging/yata-guardd.service" \
    "$STAGE/usr/lib/systemd/system/yata-guardd.service"
install -m 0644 "$ROOT/packaging/icons/yata-guard-256.png" \
    "$STAGE/usr/share/icons/hicolor/256x256/apps/yata-guard.png"
install -m 0644 "$ROOT/packaging/icons/yata-guard-512.png" \
    "$STAGE/usr/share/icons/hicolor/512x512/apps/yata-guard.png"

install -m 0644 "$ROOT/README.md" "$STAGE/usr/share/doc/$PACKAGE/README.md"
install -m 0644 "$ROOT/LICENSE" "$STAGE/usr/share/doc/$PACKAGE/LICENSE"
install -m 0644 "$ROOT/docs/CHECKS.md" "$STAGE/usr/share/doc/$PACKAGE/CHECKS.md"
install -m 0644 "$ROOT/docs/REALTIME_SERVICE.md" "$STAGE/usr/share/doc/$PACKAGE/REALTIME_SERVICE.md"
install -m 0644 "$ROOT/packaging/copyright" "$STAGE/usr/share/doc/$PACKAGE/copyright"

CHANGELOG_DATE="$(LC_ALL=C date -R)"
{
    printf '%s (%s) unstable; urgency=medium\n\n' "$PACKAGE" "$VERSION"
    printf '  * Release %s.\n\n' "$VERSION"
    printf ' -- %s  %s\n' "$MAINTAINER" "$CHANGELOG_DATE"
} | gzip -9n > "$STAGE/usr/share/doc/$PACKAGE/changelog.Debian.gz"
chmod 0644 "$STAGE/usr/share/doc/$PACKAGE/changelog.Debian.gz"

# Installed-Size is the package size in KiB (sum of regular file sizes, rounded up).
INSTALLED_SIZE="$(find "$STAGE/usr" -type f -printf '%s\n' | awk '{ total += $1 } END { printf "%d", (total + 1023) / 1024 }')"
[[ "$INSTALLED_SIZE" =~ ^[0-9]+$ ]] || die "failed to compute Installed-Size"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: $PACKAGE
Version: $VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_SIZE
Section: utils
Priority: optional
Homepage: $HOMEPAGE
Depends: $DEPENDS
Recommends: $RECOMMENDS
Description: Linux security checks, diagnostics and fixes
 Yata Guard audits a Linux desktop or small server and produces a readable
 security score with plain-language findings.
 .
 It covers malware, exposure, system, access, updates, persistence, network,
 devices, integrity and diagnostics checks. Scans are read-only; supported
 fixes require explicit confirmation and administrator authentication.
 .
 This package provides the yata-guard desktop application, the yata-cli
 terminal front end, the optional yata-guardd real-time protection service
 (not enabled by default), a desktop entry, application icons and documentation.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

install -m 0755 "$ROOT/packaging/postinst" "$STAGE/DEBIAN/postinst"
install -m 0755 "$ROOT/packaging/postrm" "$STAGE/DEBIAN/postrm"

# Normalise permissions: directories 0755, files 0644; binaries and maintainer
# scripts are explicitly 0755.
find "$STAGE" -type d -exec chmod 0755 {} +
find "$STAGE" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/usr/bin/yata-guard" "$STAGE/usr/bin/yata-cli" "$STAGE/usr/bin/yata-guardd"
chmod 0755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/postrm"

# md5sums lists every packaged file (not DEBIAN control files).
(
    cd "$STAGE"
    find usr -type f -print0 | LC_ALL=C sort -z | xargs -0 md5sum
) > "$STAGE/DEBIAN/md5sums"
chmod 0644 "$STAGE/DEBIAN/md5sums"
[[ -s "$STAGE/DEBIAN/md5sums" ]] || die "failed to generate DEBIAN/md5sums"

echo "==> Building $DEB_FILE"
rm -f -- "$DEB_FILE"
if dpkg-deb --help 2>&1 | grep -q -- '--root-owner-group'; then
    dpkg-deb --root-owner-group --build "$STAGE" "$DEB_FILE"
else
    echo "==> Note: dpkg-deb lacks --root-owner-group; building without it" >&2
    dpkg-deb --build "$STAGE" "$DEB_FILE"
fi
[[ -f "$DEB_FILE" ]] || die "package was not created: $DEB_FILE"

echo "Package created: $DEB_FILE"

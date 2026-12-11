#!/usr/bin/env bash
# Install the veraPDF validator (https://verapdf.org) unattended.
#
#   infra/verapdf/install.sh [install-dir]     (default /opt/verapdf)
#
# Needs Java 11+ (java on PATH), curl and unzip. The installer is downloaded from the
# official release site; its SHA-256 is printed so that the version used can be recorded.
set -euo pipefail
dest="${1:-/opt/verapdf}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/verapdf.zip" https://software.verapdf.org/releases/verapdf-installer.zip
sha256sum "$work/verapdf.zip"
unzip -q "$work/verapdf.zip" -d "$work"
jar="$(find "$work" -name 'verapdf-izpack-installer-*.jar' | head -n 1)"
sed "s#INSTALL_PATH#${dest}#" "$here/auto-install.xml" > "$work/auto-install.xml"
java -jar "$jar" "$work/auto-install.xml"
"$dest/verapdf" --version

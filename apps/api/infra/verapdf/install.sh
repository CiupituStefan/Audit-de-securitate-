#!/usr/bin/env bash
# Install the veraPDF validator (https://verapdf.org) unattended, pinned version.
#
#   apps/api/infra/verapdf/install.sh [install-dir]     (default /opt/verapdf)
#
# Needs Java 11+ (java on PATH), curl and unzip. The installer is downloaded from the
# official release site and checked against its SHA-256 (recorded when the version was
# adopted, Sprint 06.1). To move to another version, update both values together after
# checking the release notes; the PDF/A tests then run against it.
set -euo pipefail
VERSION="1.30.4"
SHA256="04415ef3f149526a3048b9889723e81320ddf013bd891bcc7f0f297f3eadcc23"
dest="${1:-/opt/verapdf}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl -fsSL -o "$work/verapdf.zip" \
  "https://software.verapdf.org/releases/1.30/verapdf-greenfield-${VERSION}-installer.zip"
echo "${SHA256}  $work/verapdf.zip" | sha256sum -c -
unzip -q "$work/verapdf.zip" -d "$work"
jar="$(find "$work" -name 'verapdf-izpack-installer-*.jar' | head -n 1)"
sed "s#INSTALL_PATH#${dest}#" "$here/auto-install.xml" > "$work/auto-install.xml"
java -jar "$jar" "$work/auto-install.xml"
"$dest/verapdf" --version

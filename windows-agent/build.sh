#!/usr/bin/env bash
# Copies the Windows agent where the collector serves it
# (/downloads/agent/windows/, used by install.ps1), with the agent's sum written
# into the served install.ps1, and that install.ps1's own sum into the
# dashboard's install command (frontend/src/features/security/agentRelease.js).
# Deploy the frontend with every build: until then its command refuses the new
# install.ps1.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../../expresscollect/public/downloads/agent/windows"
release="$here/../../frontend/src/features/security/agentRelease.js"
sum() { sha256sum "$1" | cut -d' ' -f1; }
mkdir -p "$out"
cp "$here/analytics-agent.ps1" "$out/"
sed -e "s/^\$PinnedSha256 = ''$/\$PinnedSha256 = '$(sum "$here/analytics-agent.ps1")'/" "$here/install.ps1" > "$out/install.ps1"
grep -q "^\$PinnedSha256 = '[0-9a-f]\{64\}'" "$out/install.ps1" \
  || { echo "install.ps1 has no \$PinnedSha256 = '' line to fill in" >&2; exit 1; }
# Upper case, as Get-FileHash prints it.
script="$(sum "$out/install.ps1" | tr a-f A-F)"
sed -i "s/^export const WINDOWS_INSTALL_SHA256 = \"[0-9a-fA-F]*\";$/export const WINDOWS_INSTALL_SHA256 = \"$script\";/" "$release"
grep -q "WINDOWS_INSTALL_SHA256 = \"$script\"" "$release" || { echo "couldn't write $release" >&2; exit 1; }
echo "Copied to $out; install.ps1 $script written to $release"

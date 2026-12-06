#!/usr/bin/env bash
# Copies the Windows agent where the collector serves it
# (/downloads/agent/windows/, used by install.ps1), with the agent's sum written
# into the served install.ps1, and that install.ps1's own sum into the
# dashboard's install command (frontend/src/features/security/agentRelease.js).
# Deploy the frontend with every build: until then its command refuses the new
# install.ps1.
set -euo pipefail
security=""
case "${1:-}" in
  --security) security="${2:-}"; [ -n "$security" ] || { echo "--security needs what the release fixes, in a few words" >&2; exit 1; } ;;
  "") ;;
  *) echo "usage: $0 [--security \"what this release fixes\"]" >&2; exit 1 ;;
esac
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../../expresscollect/public/downloads/agent/windows"
release="$here/../../frontend/src/features/security/agentRelease.js"
sum() { sha256sum "$1" | cut -d' ' -f1; }
releases="$here/../../backend/Sections/CustomerDash/security/agentReleases.json"
version="$(sed -n "s/^\$script:AgentVersion = '\(.*\)'$/\1/p" "$here/analytics-agent.ps1")"
[ -n "$version" ] || { echo "couldn't read the agent's version" >&2; exit 1; }
# The release the backend compares every server's agent with
# (backend/Sections/CustomerDash/security/agentUpdates.js): this version, and
# with --security "what it fixes", this version as the newest that fixed a
# hole, which tells every server still older than it by feed and email.
record_release() {
  python3 - "$releases" "$1" "$2" "$security" <<'PY'
import json, sys
path, kind, version, note = sys.argv[1:5]
with open(path) as f:
    data = json.load(f)
entry = data.setdefault(kind, {"version": "", "security": None})
entry["version"] = version
if note:
    entry["security"] = {"version": version, "note": note}
with open(path, "w") as f:
    f.write(json.dumps(data, indent=2) + "\n")
PY
}
mkdir -p "$out"
cp "$here/analytics-agent.ps1" "$out/"
sed -e "s/^\$PinnedSha256 = ''$/\$PinnedSha256 = '$(sum "$here/analytics-agent.ps1")'/" "$here/install.ps1" > "$out/install.ps1"
grep -q "^\$PinnedSha256 = '[0-9a-f]\{64\}'" "$out/install.ps1" \
  || { echo "install.ps1 has no \$PinnedSha256 = '' line to fill in" >&2; exit 1; }
# Upper case, as Get-FileHash prints it.
script="$(sum "$out/install.ps1" | tr a-f A-F)"
sed -i "s/^export const WINDOWS_INSTALL_SHA256 = \"[0-9a-fA-F]*\";$/export const WINDOWS_INSTALL_SHA256 = \"$script\";/" "$release"
grep -q "WINDOWS_INSTALL_SHA256 = \"$script\"" "$release" || { echo "couldn't write $release" >&2; exit 1; }
record_release windows "$version"
echo "Copied to $out; install.ps1 $script written to $release; windows agent $version${security:+ (security fix)} written to $releases"

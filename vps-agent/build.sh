#!/usr/bin/env bash
# Copies the agent where the collector serves it (/downloads/agent/, used by
# install.sh), with the agent's and the service file's sums written into the
# served install.sh, and that install.sh's own sum into the dashboard's install
# command (frontend/src/features/security/agentRelease.js). Deploy the frontend
# with every build: until then its command refuses the new install.sh.
set -euo pipefail
security=""
case "${1:-}" in
  --security) security="${2:-}"; [ -n "$security" ] || { echo "--security needs what the release fixes, in a few words" >&2; exit 1; } ;;
  "") ;;
  *) echo "usage: $0 [--security \"what this release fixes\"]" >&2; exit 1 ;;
esac
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../../expresscollect/public/downloads/agent"
release="$here/../../frontend/src/features/security/agentRelease.js"
sum() { sha256sum "$1" | cut -d' ' -f1; }
releases="$here/../../backend/Sections/CustomerDash/security/agentReleases.json"
version="$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$here/analytics-agent")"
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
cp "$here/analytics-agent" "$here/analytics-agent.service" "$out/"
sed -e "s/^AGENT_SHA256=\"\"$/AGENT_SHA256=\"$(sum "$here/analytics-agent")\"/" \
    -e "s/^SERVICE_SHA256=\"\"$/SERVICE_SHA256=\"$(sum "$here/analytics-agent.service")\"/" \
    "$here/install.sh" > "$out/install.sh"
grep -q '^AGENT_SHA256="[0-9a-f]\{64\}"$' "$out/install.sh" && grep -q '^SERVICE_SHA256="[0-9a-f]\{64\}"$' "$out/install.sh" \
  || { echo "install.sh has no AGENT_SHA256=\"\" / SERVICE_SHA256=\"\" line to fill in" >&2; exit 1; }
script="$(sum "$out/install.sh")"
sed -i "s/^export const LINUX_INSTALL_SHA256 = \"[0-9a-f]*\";$/export const LINUX_INSTALL_SHA256 = \"$script\";/" "$release"
grep -q "LINUX_INSTALL_SHA256 = \"$script\"" "$release" || { echo "couldn't write $release" >&2; exit 1; }
record_release linux "$version"
echo "Copied to $out; install.sh $script written to $release; linux agent $version${security:+ (security fix)} written to $releases"

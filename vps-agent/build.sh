#!/usr/bin/env bash
# Copies the agent where the collector serves it (/downloads/agent/, used by
# install.sh), with the agent's and the service file's sums written into the
# served install.sh, and that install.sh's own sum into the dashboard's install
# command (frontend/src/features/security/agentRelease.js). Deploy the frontend
# with every build: until then its command refuses the new install.sh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../../expresscollect/public/downloads/agent"
release="$here/../../frontend/src/features/security/agentRelease.js"
sum() { sha256sum "$1" | cut -d' ' -f1; }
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
echo "Copied to $out; install.sh $script written to $release"

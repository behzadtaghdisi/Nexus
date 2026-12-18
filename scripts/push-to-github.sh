#!/usr/bin/env bash
# One-click push to https://github.com/behzadtaghdisi/Nexus.git (v5.2.0)
set -euo pipefail

DEFAULT_REPO="https://github.com/behzadtaghdisi/Nexus.git"
read -rp "GitHub Repo URL [Enter for ${DEFAULT_REPO}]: " REPO_URL
REPO_URL="${REPO_URL:-$DEFAULT_REPO}"

if [[ ! -d .git ]]; then
    git init
    git branch -M main
fi

if git remote get-url origin >/dev/null 2>&1; then
    git remote set-url origin "$REPO_URL"
else
    git remote add origin "$REPO_URL"
fi

git add -A
git commit -m "Nexus Tunnel v5.2.0 - Next-Gen Mux-Free Ecosystem: Pre-Warmed 1-to-1 AnyTLS Direct Pool + Native XHTTP-H2 + AES-GCM QUIC-v2 + Mutual EKM + Masked SessionID + Per-Lane Failover + CAKE Shaper + Wartime Asym-L3 Split-Carrier & Foreign Spoof-TX + Auto-Firewall" || echo "Nothing new to commit."
git push -u origin main --force
echo "✔ Successfully pushed v5.2.0 to ${REPO_URL}!"

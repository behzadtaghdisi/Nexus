#!/usr/bin/env bash
# One-click push to https://github.com/behzadtaghdisi/Nexus.git (v5.1.5)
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
git commit -m "Nexus Tunnel v5.1.5 - Clean v5.1.4 Mux-Free Core + Fixed Zero-Go Pre-Built Release Installer & 1-Click SSH Deploy" || echo "Nothing new to commit."
git push -u origin main --force
echo "✔ Successfully pushed v5.1.5 to ${REPO_URL}!"

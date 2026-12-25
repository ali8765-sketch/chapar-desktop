#!/bin/bash
# For the owner, in the private project: commits the desktop work, pushes it, and sends desktop/ to the public
# repository, where GitHub Actions tests it. Safe to run again. Usage: desktop/packaging/publish.sh "message"
set -euo pipefail
cd "$(dirname "$0")/../.."
message=${1:-Update the desktop app}
private_account=spacealab
public_account=ali8765-sketch
public=$public_account/chapar-desktop
secrets=secrets/desktop-build.env
if [ ! -d .git ] || [ ! -f "$secrets" ]; then echo "run this in the private project" >&2; exit 1; fi

echo "== 1/4 commit"
git add desktop backend docs site site-brief tools AGENTS.md Obsidian/Worklog.md Obsidian/Memory.md \
  server/main/.env.example server/main/docker-compose.yml
if git diff --cached --quiet; then echo "nothing new"; else git commit -q -m "$message"; fi
echo "== 2/4 push the private project"
git push
echo "== 3/4 build values as repository secrets"
trap 'gh auth switch -u "$private_account"' EXIT
gh auth switch -u "$public_account"
gh secret set -f "$secrets" -R "$public"
echo "== 4/4 push the public repository"
git subtree split -q --prefix=desktop -b desktop-public
git push "https://github.com/$public.git" desktop-public:main
echo "DONE: https://github.com/$public/actions"

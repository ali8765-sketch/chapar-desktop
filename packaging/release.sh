#!/bin/bash
# For the owner, in the private project: publishes a version for download. Sends the code (publish.sh), pushes
# the tag to the public repository, waits until GitHub has tested and built it, then asks before publishing.
# Safe to run again. Usage: desktop/packaging/release.sh 0.1.0 (first draft: Perplexity)
set -euo pipefail
cd "$(dirname "$0")/../.."
private_account=spacealab
public_account=ali8765-sketch
public=$public_account/chapar-desktop
remote=https://github.com/$public.git
poll=${POLL_SECONDS:-15}

fail() { echo "STOP: $*" >&2; exit 1; }
version=${1:-}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "give a version, for example: release.sh 0.1.0"
tag=v$version

echo "== 1/4 send the code"
desktop/packaging/publish.sh "Release desktop $tag"
commit=$(git rev-parse refs/heads/desktop-public)

trap 'gh auth switch -u "$private_account" >/dev/null 2>&1 || true' EXIT
gh auth switch -u "$public_account"

# "id draft" for every release of this tag; drafts are visible only to the repository's owner.
releases() { gh api --paginate "repos/$public/releases" --jq ".[] | select(.tag_name == \"$tag\") | \"\(.id) \(.draft)\""; }
runs() { gh run list -R "$public" -w release.yml -c "$commit" -L 50 --json databaseId,headBranch --jq ".[] | select(.headBranch == \"$tag\") | .databaseId"; }

echo "== 2/4 earlier attempts of $tag"
found=$(releases)
if grep -q ' false$' <<<"$found"; then fail "$tag is already published: choose a new version number"; fi
tagged=$(git ls-remote "$remote" "refs/tags/$tag" | cut -f1)
if [ -n "$found" ] && [ "$tagged" = "$commit" ]; then
  echo "a tested draft of exactly this code is ready"
else
  while read -r id _; do
    if [ -n "$id" ]; then gh api -X DELETE "repos/$public/releases/$id"; echo "old draft removed"; fi
  done <<<"$found"
  old_runs=$(runs)
  if [ -n "$tagged" ]; then git push -q "$remote" ":refs/tags/$tag"; echo "old tag removed"; fi

  echo "== 3/4 test and build on GitHub (about 10 minutes, leave this window open)"
  # GitHub can refuse the tag for a moment ("missing necessary objects", 2026-12-24) because the commit it
  # points to arrived only seconds ago.
  pushed=
  for delay in ${TAG_DELAYS:-5 10 20 40}; do
    sleep "$delay"
    if message=$(git push -q "$remote" "$commit:refs/tags/$tag" 2>&1); then pushed=yes; break; fi
    echo "GitHub is not ready for the tag yet, trying again"
  done
  [ -n "$pushed" ] || fail "GitHub refused the tag: $message"
  run=
  for _ in {1..20}; do
    sleep "$poll"
    run=$(grep -vxF -e "${old_runs:-none}" <<<"$(runs)" | head -n 1 || true)
    if [ -n "$run" ]; then break; fi
  done
  [ -n "$run" ] || fail "the tests did not start: https://github.com/$public/actions"
  url=https://github.com/$public/actions/runs/$run
  echo "$url"
  while :; do
    # A short network failure must not end the wait.
    state=$(gh run view "$run" -R "$public" --json status,conclusion --jq '.status + " " + .conclusion' || echo unknown)
    case $state in
      "completed success") break ;;
      completed*) fail "the tests or the build failed, nothing was published: $url" ;;
    esac
    echo "$(date +%H:%M:%S) still running"
    sleep "$poll"
  done
  found=$(releases)
fi

echo "== 4/4 publish"
draft=$(head -n 1 <<<"$found" | cut -d' ' -f1)
[ -n "$draft" ] || fail "no draft found: https://github.com/$public/releases"
gh api "repos/$public/releases/$draft" --jq '.assets[] | "  " + .name'
answer=
read -r -p "All tests passed. Publish $tag for everyone? [y/N] " answer || true
case $answer in
  y | Y) gh api -X PATCH "repos/$public/releases/$draft" -F draft=false --jq '"DONE: " + .html_url' ;;
  *) echo "Not published. The draft is kept; run the same command again to publish it." ;;
esac

#!/usr/bin/env bash
# Protect `main`: a review and the required checks before every merge, no force-push, no deletion.
# For the owner of the repository to run once, after reading it. It changes settings on GitHub, so nothing runs it by itself.
#   bash scripts/ci/protect-main.sh            show what would be sent
#   bash scripts/ci/protect-main.sh --apply    send it (needs `gh auth login` as the owner)
# With one maintainer nobody else can approve: then set REVIEWS=0, the checks stay required.
set -Eeuo pipefail
repo=${REPO:-jemsbond706/sentinel-ai}
body=$(cat <<JSON
{
  "required_status_checks": {"strict": true, "contexts": ["dependencies", "api", "web", "compose"]},
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": ${REVIEWS:-1}, "dismiss_stale_reviews": true},
  "restrictions": null,
  "required_conversation_resolution": true,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
)
echo "$body"
[[ ${1:-} == --apply ]] || { echo "Not sent. Add --apply to protect main of $repo." >&2; exit 0; }
gh api -X PUT "repos/$repo/branches/main/protection" --input - <<< "$body" > /dev/null
echo "main of $repo is protected."

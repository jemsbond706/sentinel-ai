#!/usr/bin/env bash
set -Eeuo pipefail

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

if [[ $# != 2 || $1 != --backup-verified || ! $2 =~ ^[[:xdigit:]]{40}$ ]]; then
  fail 'Usage: bash scripts/update-local.sh --backup-verified <approved-commit-sha>'
fi
target=${2,,}
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
for tool in git docker flock; do
  command -v "$tool" >/dev/null || fail "Required command missing: $tool"
done

# Keep concurrent invocations from changing the same checkout.
lock=$(git rev-parse --git-path sentinel-update.lock)
exec 9>"$lock"
flock -n 9 || fail 'An update is already running in this checkout.'
[[ $(git symbolic-ref --quiet --short HEAD) == main ]] || fail 'Check out local main before updating.'
[[ -z $(git status --porcelain --untracked-files=all) ]] || fail 'Commit or move local changes before updating.'
[[ -f .env && -r .env ]] || fail 'Existing readable .env required. See docs/DEPLOYMENT.md.'
case $(git remote get-url origin) in
  https://github.com/jemsbond706/sentinel-ai|https://github.com/jemsbond706/sentinel-ai.git|git@github.com:jemsbond706/sentinel-ai.git) ;;
  # The name of the repository before it moved.
  https://github.com/jemsbondd/sentinel-ai|https://github.com/jemsbondd/sentinel-ai.git|git@github.com:jemsbondd/sentinel-ai.git) ;;
  *) fail 'origin must point to GitHub jemsbond706/sentinel-ai.' ;;
esac

compose=(docker compose --env-file .env -f infra/docker/compose.yaml)
docker info >/dev/null
"${compose[@]}" config --quiet
git fetch --no-tags origin '+refs/heads/main:refs/remotes/origin/main'
previous=$(git rev-parse HEAD)
git merge-base --is-ancestor "$target" origin/main || fail 'Approved commit must be on GitHub main.'
git merge-base --is-ancestor "$previous" "$target" || fail 'Approved commit must fast-forward local main.'

stage='Git fast-forward'
trap 'code=$?; printf "Update failed during %s (exit %s). Previous commit: %s. See docs/DEPLOYMENT.md for recovery.\n" "$stage" "$code" "$previous" >&2; exit "$code"' ERR
git merge --ff-only --no-overwrite-ignore "$target"
stage='Missing secrets in .env'
# A release may need new ones; what is already set stays.
bash scripts/init-env.sh
stage='Compose configuration'
"${compose[@]}" config --quiet
stage='Docker image build'
"${compose[@]}" build
stage='Service startup and health checks'
"${compose[@]}" up -d --no-build --wait --wait-timeout 180
printf 'Updated %s to %s. Compose services are running or healthy.\n' "$previous" "$target"
"${compose[@]}" ps

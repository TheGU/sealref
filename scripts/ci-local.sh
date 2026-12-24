#!/usr/bin/env bash
# Runs the Linux jobs of the CI and Audit workflows on one commit with act, the way GitHub runs them
# on a pull request. Usage: scripts/ci-local.sh [<commit>]   (default HEAD)
set -euo pipefail

root=$(git rev-parse --show-toplevel)
sha=$(git -C "$root" rev-parse --verify "${1:-HEAD}^{commit}")
image=sealref-act-runner:latest
lock=sealref-act-lock
wait_minutes=30

for tool in act docker; do
    command -v "$tool" >/dev/null || { echo "ci-local: $tool is not installed; see CONTRIBUTING.md" >&2; exit 2; }
done

work=$(mktemp -d "${TMPDIR:-/tmp}/sealref-ci.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Git exports GIT_DIR to a hook when the push starts in a linked worktree, and it overrides -C.
unset $(git rev-parse --local-env-vars)

# CI checks out LF line endings on Linux, whatever this checkout uses.
git clone --quiet --no-checkout --config core.autocrlf=false "$root" "$work/src"
git -C "$work/src" checkout --quiet --detach "$sha"

# act names containers after the workflow and job only, so overlapping runs remove each other's.
# The lock is a container because Docker allows one per name, and it ends when its stdin closes: once
# this script and act have both ended, killed or not.
take_lock() {
    local limit=$((SECONDS + 120))
    : >"$work/lock"
    exec 9> >(docker run --rm --interactive --name "$lock" --label "$lock" busybox \
        sh -c 'echo held; cat' >"$work/lock" 2>&1 || echo refused >>"$work/lock")
    until grep -qx 'held\|refused' "$work/lock" || [ "$SECONDS" -ge "$limit" ]; do sleep 0.2; done
    grep -qx held "$work/lock"
}

give_up=$((SECONDS + wait_minutes * 60))
waiting=
until take_lock; do
    if ! grep -q 'is already in use' "$work/lock"; then
        echo "ci-local: could not start the lock container $lock. Docker's output, if any:" >&2
        cat "$work/lock" >&2
        exit 1
    fi
    if [ "$SECONDS" -ge "$give_up" ]; then
        echo "ci-local: gave up after $wait_minutes minutes: another run still holds the container $lock" >&2
        exit 1
    fi
    if [ -z "$waiting" ]; then
        echo "ci-local: another run is active on this machine; waiting up to $wait_minutes minutes for it to end"
        waiting=1
    fi
    # A run killed between creating and starting its lock leaves one that --rm never removes.
    docker container prune --force --filter "label=$lock" --filter until=1m >/dev/null || true
    sleep 5
done

leftovers=$(docker ps --all --quiet --filter name=^act- --filter volume=sealref-act-target)
if [ -n "$leftovers" ]; then
    echo "ci-local: removing containers left by a run that was killed"
    docker rm --force $leftovers >/dev/null
fi

echo "ci-local: building the runner image"
docker build --pull --quiet --tag "$image" "$root/.github/act" >/dev/null

echo "ci-local: running CI on $(git -C "$work/src" log -1 --format='%h %s')"
cd "$work/src"
# Git Bash on Windows would otherwise rewrite the container paths below into Windows paths.
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' act pull_request \
    --platform "ubuntu-latest=$image" \
    --pull=false \
    --matrix os:ubuntu-latest \
    --container-daemon-socket /var/run/docker.sock \
    --env CARGO_TARGET_DIR=/ctarget \
    --container-options "--volume sealref-act-cargo-registry:/usr/local/cargo/registry --volume sealref-act-target:/ctarget" \
    --concurrent-jobs 2 \
    --rm
echo "ci-local: every Linux job passed on $sha. Windows jobs run only on GitHub."

#!/usr/bin/env bash
# No polling: a tag-first run defers to the successful CI workflow_run event.
set -euo pipefail
printf 'ready=false\n' >> "$GITHUB_OUTPUT"
if [ "$GITHUB_EVENT_NAME" = workflow_run ]; then
    if ! jq -e --arg repo "$GITHUB_REPOSITORY" '
        .workflow_run.name == "CI" and
        .workflow_run.path == ".github/workflows/ci.yaml" and
        .workflow_run.event == "push" and
        (.workflow_run.head_branch | test("^(main|release/[0-9]+\\.[0-9]+)$")) and
        .workflow_run.head_repository.full_name == $repo and
        .workflow_run.conclusion == "success"' "$GITHUB_EVENT_PATH" > /dev/null; then
        exit 0
    fi
    release_sha=$(jq -r '.workflow_run.head_sha' "$GITHUB_EVENT_PATH")
else
    if [ "$GITHUB_REF_TYPE" != tag ]; then
        echo 'Manual publication requires a release tag.' >&2
        exit 1
    fi
    release_sha="$GITHUB_SHA"
fi
if [[ ! "$release_sha" =~ ^[a-f0-9]{40}$ ]]; then
    echo 'Invalid release commit.' >&2
    exit 1
fi
source=$(gh api "repos/${GITHUB_REPOSITORY}/contents/Directory.Build.props?ref=${release_sha}" \
    -H 'Accept: application/vnd.github.raw+json')
version=$(printf '%s' "$source" | sed -n 's/.*<Version>\([^<]*\)<\/Version>.*/\1/p')
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]]; then
    echo 'Invalid package version.' >&2
    exit 1
fi
release_tag="v${version}"
# A patch is released from the branch of its own line, never of another one.
core="${version%%-*}"
release_line="release/${core%.*}"
if [ "$GITHUB_EVENT_NAME" != workflow_run ] && [ "$GITHUB_REF_NAME" != "$release_tag" ]; then
    echo 'Release tag does not match the package version.' >&2
    exit 1
fi
# The tag may not exist yet when CI finishes; the later tag event will retry.
if ! ref=$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/tags/${release_tag}" 2>/dev/null); then
    exit 0
fi
for depth in 1 2 3 4; do
    type=$(printf '%s' "$ref" | jq -r '.object.type')
    target=$(printf '%s' "$ref" | jq -r '.object.sha')
    if [ "$type" = commit ]; then
        break
    fi
    if [ "$type" != tag ] || [[ ! "$target" =~ ^[a-f0-9]{40}$ ]]; then
        exit 1
    fi
    ref=$(gh api "repos/${GITHUB_REPOSITORY}/git/tags/${target}")
done
if [ "$type" != commit ] || [ "$target" != "$release_sha" ]; then
    echo 'No matching release tag for this exact CI commit.'
    exit 0
fi
ci=$(gh api --method GET "repos/${GITHUB_REPOSITORY}/actions/workflows/ci.yaml/runs" \
    -f head_sha="$release_sha" -f event=push -f per_page=100)
if ! release_branch=$(printf '%s' "$ci" | jq -er --arg sha "$release_sha" --arg repo "$GITHUB_REPOSITORY" --arg line "$release_line" '
    [.workflow_runs[] | select(.head_sha == $sha and (.head_branch == "main" or .head_branch == $line) and
        .event == "push" and .head_repository.full_name == $repo)] |
    sort_by(.run_number) | last |
    select(.status == "completed" and .conclusion == "success") | .head_branch'); then
    echo "Exact CI on main or ${release_line} is not green yet; publication deferred without waiting."
    exit 0
fi
printf 'ready=true\nsha=%s\ntag=%s\nbranch=%s\n' "$release_sha" "$release_tag" "$release_branch" >> "$GITHUB_OUTPUT"

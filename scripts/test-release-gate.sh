#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir "$fixture/bin"
cat > "$fixture/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
case "$*" in
    *contents/Directory.Build.props*) printf '<Project><Version>0.19.0</Version></Project>' ;;
    *git/ref/tags*)
        if [ "$TEST_CASE" = no-tag ]; then exit 1; fi
        target="$TEST_SHA"
        if [ "$TEST_CASE" = wrong-sha ]; then target=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; fi
        printf '{"object":{"type":"commit","sha":"%s"}}' "$target"
        ;;
    *actions/workflows/ci.yaml/runs*)
        state=completed; conclusion=success
        if [ "$TEST_CASE" = running ]; then state=in_progress; conclusion=null; fi
        if [ "$TEST_CASE" = failed ]; then conclusion=failure; fi
        printf '{"workflow_runs":[{"head_sha":"%s","head_branch":"%s","event":"push","head_repository":{"full_name":"fabricatorsltd/tasselli-dotnet"},"run_number":1,"status":"%s","conclusion":"%s"}]}' "$TEST_SHA" "$TEST_BRANCH" "$state" "$conclusion"
        ;;
    *) echo 'Unexpected API call.' >&2; exit 1 ;;
esac
GH
chmod +x "$fixture/bin/gh"
export PATH="$fixture/bin:$PATH"
export GITHUB_REPOSITORY=fabricatorsltd/tasselli-dotnet
export TEST_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export GITHUB_SHA="$TEST_SHA"
export GITHUB_REF_TYPE=tag
export GITHUB_REF_NAME=v0.19.0
export GITHUB_EVENT_PATH="$fixture/event.json"
export GITHUB_OUTPUT="$fixture/output"
for scenario in tag-green tag-running ci-green ci-no-tag ci-wrong-sha ci-failed ci-fork ci-manual manual-branch tag-mismatch \
    tag-release-line ci-release-line tag-other-line ci-other-line tag-feature-branch ci-feature-branch; do
    GITHUB_EVENT_NAME=workflow_run
    TEST_CASE=green
    TEST_BRANCH=main
    GITHUB_REF_TYPE=tag
    GITHUB_REF_NAME=v0.19.0
    expected=false
    expected_exit=0
    case "$scenario" in
        tag-green) GITHUB_EVENT_NAME=push; expected=true ;;
        tag-running) GITHUB_EVENT_NAME=push; TEST_CASE=running ;;
        ci-green) expected=true ;;
        ci-no-tag) TEST_CASE=no-tag ;;
        ci-wrong-sha) TEST_CASE=wrong-sha ;;
        ci-failed) TEST_CASE=failed ;;
        manual-branch) GITHUB_EVENT_NAME=workflow_dispatch; GITHUB_REF_TYPE=branch; expected_exit=1 ;;
        tag-mismatch) GITHUB_EVENT_NAME=push; GITHUB_REF_NAME=v0.18.0; expected_exit=1 ;;
        tag-release-line) GITHUB_EVENT_NAME=push; TEST_BRANCH=release/0.19; expected=true ;;
        ci-release-line) TEST_BRANCH=release/0.19; expected=true ;;
        tag-other-line) GITHUB_EVENT_NAME=push; TEST_BRANCH=release/0.1 ;;
        ci-other-line) TEST_BRANCH=release/0.18 ;;
        tag-feature-branch) GITHUB_EVENT_NAME=push; TEST_BRANCH=fix/release/0.19 ;;
        ci-feature-branch) TEST_BRANCH=release/0.19-test ;;
    esac
    repo="$GITHUB_REPOSITORY"
    if [ "$scenario" = ci-fork ]; then repo=untrusted/fork; fi
    event=push
    if [ "$scenario" = ci-manual ]; then event=workflow_dispatch; fi
    printf '{"workflow_run":{"name":"CI","path":".github/workflows/ci.yaml","event":"%s","head_branch":"%s","head_repository":{"full_name":"%s"},"conclusion":"success","head_sha":"%s"}}' "$event" "$TEST_BRANCH" "$repo" "$TEST_SHA" > "$GITHUB_EVENT_PATH"
    : > "$GITHUB_OUTPUT"
    export GITHUB_EVENT_NAME GITHUB_REF_TYPE GITHUB_REF_NAME TEST_CASE TEST_BRANCH
    actual_exit=0
    bash "$script_dir/release-gate.sh" > "$fixture/log" 2>&1 || actual_exit=$?
    actual=$(sed -n 's/^ready=//p' "$GITHUB_OUTPUT" | tail -1)
    if [ "$actual" != "$expected" ] || [ "$actual_exit" != "$expected_exit" ]; then
        echo "Release gate failed: $scenario ($actual/$actual_exit)." >&2
        cat "$fixture/log" >&2
        exit 1
    fi
    if [ "$expected" = true ]; then
        grep -q "^sha=$TEST_SHA$" "$GITHUB_OUTPUT"
        grep -q '^tag=v0.19.0$' "$GITHUB_OUTPUT"
        grep -q "^branch=$TEST_BRANCH$" "$GITHUB_OUTPUT"
    fi
    echo "Passed: $scenario"
done

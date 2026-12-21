#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir "$fixture/bin"
cat > "$fixture/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
filter=${*: -1}
case "$*" in
    *'--method GET'*'state=open'*'creator=github-actions[bot]'*)
        if [ "$TEST_CASE" = unreachable ]; then exit 1; fi
        title='Another issue'
        if [ "$TEST_CASE" = open ]; then title='The pinned libsodium needs attention'; fi
        printf '[{"number":7,"title":"%s"}]' "$title" | jq -r "$filter"
        ;;
    *'--method POST'*/assignees*)
        cat > "$TEST_FIXTURE/assignees"
        if [ "$TEST_CASE" = unassigned ]; then
            printf '{"assignees":[{"login":"pietrodicaprio"}]}' | jq -r "$filter"
        else
            jq '{assignees: [.assignees[] | {login: .}]}' "$TEST_FIXTURE/assignees" | jq -r "$filter"
        fi
        ;;
    *'--method POST'*/issues*)
        cat > "$TEST_FIXTURE/issue"
        printf '{"number":8}' | jq -r "$filter"
        ;;
    *) echo 'Unexpected API call.' >&2; exit 1 ;;
esac
GH
chmod +x "$fixture/bin/gh"
export PATH="$fixture/bin:$PATH"
export TEST_FIXTURE="$fixture"
export GITHUB_SERVER_URL=https://github.com
export GITHUB_REPOSITORY=fabricatorsltd/tasselli-dotnet
export GITHUB_RUN_ID=1
for scenario in new no-report open unassigned unreachable; do
    rm -f "$fixture/issue" "$fixture/assignees"
    # Shell syntax in the text must arrive as text.
    REPORT='- "$(exit 9)" `id` finding'
    expected_text=$REPORT
    expected_exit=0
    expected_issue=true
    case "$scenario" in
        no-report) REPORT=''; expected_text='stopped before it gave a result' ;;
        open) expected_issue=false ;;
        unassigned) expected_exit=1 ;;
        unreachable) expected_exit=1; expected_issue=false ;;
    esac
    export REPORT TEST_CASE="$scenario"
    actual_exit=0
    bash "$script_dir/libsodium-issue.sh" > /dev/null || actual_exit=$?
    actual_issue=false
    if [ -f "$fixture/issue" ]; then
        actual_issue=true
        jq -e --arg text "$expected_text" \
            '.title == "The pinned libsodium needs attention" and (.body | contains($text) and contains("/actions/runs/1"))' \
            "$fixture/issue" > /dev/null
        jq -e '.assignees == ["pietrodicaprio", "mirkobrombin"]' "$fixture/assignees" > /dev/null
    fi
    if [ "$actual_exit" != "$expected_exit" ] || [ "$actual_issue" != "$expected_issue" ]; then
        echo "Libsodium issue scenario failed: $scenario" >&2
        exit 1
    fi
done
echo 'Libsodium issue scenarios passed.'

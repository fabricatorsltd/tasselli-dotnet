#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd "$(dirname "$0")" && pwd)
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir "$fixture/bin"
# Keeps the issues and comments it receives, so the runs below follow each
# other like weeks do.
cat > "$fixture/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
cd "$TEST_FIXTURE"
filter=${*: -1}
bot='{user: {login: "github-actions[bot]"}}'
add() {
    jq --slurpfile new /dev/stdin ". + [\$new[0] + $bot + {number: 8}]" "$1" > "$1.new"
    mv "$1.new" "$1"
}
if [ -f unreachable ]; then exit 1; fi
case "$*" in
    *'--method GET'*/issues/8/comments*) jq -r "$filter" comments ;;
    *'--method GET'*'state=open'*'creator=github-actions[bot]'*)
        jq "map(select(.user.login == \"github-actions[bot]\"))" issues | jq -r "$filter"
        ;;
    *'--method POST'*/issues/8/comments*) add comments ;;
    *'--method POST'*/issues/8/assignees*)
        jq '{assignees: [.assignees[] | {login: .}]}' > assignees
        if [ -f unassigned ]; then
            jq 'del(.assignees[1])' assignees | jq -r "$filter"
        else
            jq -r "$filter" assignees
        fi
        ;;
    *'--method POST'*/issues' '*)
        add issues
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
export GITHUB_RUN_ID=0

reset() {
    rm -f "$fixture/unreachable" "$fixture/unassigned" "$fixture/assignees"
    # Someone else's issue with the title of ours.
    echo '[{"number":7,"title":"The pinned libsodium needs attention","body":"","user":{"login":"someone"}}]' > "$fixture/issues"
    echo '[]' > "$fixture/comments"
}

# week <name> <check result> <report> <exit code> <issues> <comments>
week() {
    GITHUB_RUN_ID=$((GITHUB_RUN_ID + 1))
    actual_exit=0
    CHECK_RESULT=$2 REPORT=$3 bash "$script_dir/libsodium-issue.sh" > /dev/null || actual_exit=$?
    actual="$actual_exit $(jq 'map(select(.number == 8)) | length' "$fixture/issues") $(jq 'map(select(.user.login != "someone")) | length' "$fixture/comments")"
    if [ "$actual" != "$4 $5 $6" ]; then
        echo "Libsodium issue scenario failed: $1 ($actual)" >&2
        exit 1
    fi
    echo "Passed: $1"
}

# Shell syntax in the text must arrive as text.
first='- "$(exit 9)" `id` finding'
second='The pinned libsodium is listed.'
reset
week 'nothing to do' success '' 0 0 0
week 'new finding' success "$first" 0 1 0
jq -e --arg text "$first" \
    '.[1].body | startswith($text) and contains("/actions/runs/2)") and contains("@pietrodicaprio @mirkobrombin")' "$fixture/issues" > /dev/null
jq -e '.assignees | map(.login) == ["pietrodicaprio", "mirkobrombin"]' "$fixture/assignees" > /dev/null
week 'same finding' success "$first" 0 1 0
week 'changed finding' success "$second" 0 1 1
jq -e --arg text "$second" \
    '.[0].body | startswith($text) and contains("@pietrodicaprio @mirkobrombin")' "$fixture/comments" > /dev/null
week 'same changed finding' success "$second" 0 1 1
week 'back to the first finding' success "$first" 0 1 2
week 'failure after a report' failure '' 0 1 3
week 'same failure' failure '' 0 1 3
week 'nothing to do any more' success '' 0 1 4
week 'still nothing to do' success '' 0 1 4
week 'same failure after a good check' failure '' 0 1 5

# The marker of the next finding, written by someone else.
hash=$(printf '%s' "$second" | shasum -a 256 | cut -d ' ' -f 1)
jq --arg body "<!-- libsodium-check: $hash -->" \
    '. + [{body: $body, user: {login: "someone"}}]' "$fixture/comments" > "$fixture/forged"
mv "$fixture/forged" "$fixture/comments"
week 'forged marker' success "$second" 0 1 6

reset
week 'failure without an issue' failure '' 0 1 0
reset
touch "$fixture/unassigned"
week 'one person not assigned' success "$first" 1 1 0
reset
touch "$fixture/unreachable"
week 'unreachable' success "$first" 1 0 0

#!/usr/bin/env bash
# Opens the issue of the weekly libsodium check. When it is already open, adds
# a comment, but only if the result differs from the last one written there.
# REPORT is the text of the check: empty when there is nothing to do, and also
# when the check stopped before writing one, which CHECK_RESULT tells apart.
set -euo pipefail
title='The pinned libsodium needs attention'
assignees=(pietrodicaprio mirkobrombin)
run="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
clear=false
if [ -z "${REPORT:-}" ]; then
    if [ "$CHECK_RESULT" = success ]; then
        clear=true
        REPORT='The weekly check of the pinned libsodium found nothing to do any more. This issue can be closed.'
    else
        REPORT='The weekly check of the pinned libsodium stopped before it gave a result. Nothing was compared: read the log of the run.'
    fi
fi

# A hidden line with the hash of the text, without the link to the run.
hash=$(printf '%s' "$REPORT" | shasum -a 256 | cut -d ' ' -f 1)
body="$REPORT

[Run]($run)"
marker="<!-- libsodium-check: $hash -->"
read_marker='((.body // "") | [scan("<!-- libsodium-check: ([0-9a-f]{64}) -->")] | last | .[0]?) // "none"'

# Anyone can write this title or marker, so only the text of this workflow's
# own account counts.
open=$(gh api --method GET --paginate "repos/$GITHUB_REPOSITORY/issues" \
    -f state=open -f 'creator=github-actions[bot]' -f per_page=100 \
    --jq ".[] | select(.title == \"$title\" and .pull_request == null) | \"\(.number) \($read_marker)\"")
if [ -n "$open" ]; then
    read -r number last <<< "$open"
    comments=$(gh api --method GET --paginate "repos/$GITHUB_REPOSITORY/issues/$number/comments" \
        -f per_page=100 \
        --jq ".[] | select(.user.login == \"github-actions[bot]\") | $read_marker | select(. != \"none\")")
    if [ -n "$comments" ]; then
        last=${comments##*$'\n'}
    fi
    if [ "$last" = "$hash" ]; then
        echo "Already in #$number"
        exit 0
    fi
    jq -n --arg body "$body

${assignees[*]/#/@}
$marker" '{body: $body}' |
        gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$number/comments" --input - --silent
    echo "Added to #$number"
    exit 0
fi
if [ "$clear" = true ]; then
    exit 0
fi

# The names are in the text too: a failed assignment is not tried again, and
# the mention still reaches that person.
number=$(jq -n --arg title "$title" --arg body "$body

${assignees[*]/#/@}
$marker" '{title: $title, body: $body}' |
    gh api --method POST "repos/$GITHUB_REPOSITORY/issues" --input - --jq .number)
echo "Opened #$number"

# A second call: a name GitHub does not accept must not prevent the issue.
# GitHub ignores such a name without an error, hence the comparison.
assigned=$(jq -n '{assignees: $ARGS.positional}' --args "${assignees[@]}" |
    gh api --method POST "repos/$GITHUB_REPOSITORY/issues/$number/assignees" \
        --input - --jq '.assignees[].login')
for assignee in "${assignees[@]}"; do
    if ! grep -qix -- "$assignee" <<< "$assigned"; then
        echo "::error::Issue #$number is not assigned to $assignee: give the account access to the repository."
        exit 1
    fi
done

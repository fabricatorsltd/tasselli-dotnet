#!/usr/bin/env bash
# Opens the issue of the weekly libsodium check, or leaves the one already open.
# REPORT is the text of the check, empty when it stopped before writing one.
set -euo pipefail
title='The pinned libsodium needs attention'
assignees=(pietrodicaprio mirkobrombin)
run="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"

# Anyone can open an issue with this title, so only one of this workflow counts.
number=$(gh api --method GET --paginate "repos/$GITHUB_REPOSITORY/issues" \
    -f state=open -f 'creator=github-actions[bot]' -f per_page=100 \
    --jq ".[] | select(.title == \"$title\" and .pull_request == null) | .number")
if [ -n "$number" ]; then
    echo "Already open: #${number//$'\n'/, #}"
    exit 0
fi

if [ -z "${REPORT:-}" ]; then
    REPORT='The weekly check of the pinned libsodium stopped before it gave a result. Nothing was compared: read the log of the run.'
fi
number=$(jq -n --arg title "$title" --arg body "$REPORT

[Run]($run)" '{title: $title, body: $body}' |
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

#!/usr/bin/env bash
set -euo pipefail

tag=${1:-}
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    printf 'Expected a release tag vX.Y.Z; got: %s\n' "$tag" >&2
    exit 1
fi

# Local release-tag and the release workflow both operate on HEAD, not drafts.
git show HEAD:CHANGELOG.md | awk -v heading="## $tag" '
    function note_text(line,    stop) {
        while (length(line)) {
            if (!in_comment) {
                if (!match(line, /^ {0,3}<!--/)) return line
                line = substr(line, RLENGTH + 1)
                in_comment = 1
            }
            stop = index(line, "-->")
            if (!stop) return ""
            line = substr(line, stop + 3)
            in_comment = 0
        }
        return ""
    }

    { sub(/\r$/, "") }
    !in_comment && match($0, /^ {0,3}(`{3,}|~{3,})/) {
        marker = substr($0, 1, RLENGTH)
        tail = substr($0, RLENGTH + 1)
        sub(/^ */, "", marker)
        if (fence == "" && (substr(marker, 1, 1) == "~" || !index(tail, "`"))) {
            fence = marker
            if (selected) notes = notes $0 "\n"
            next
        }
        if (fence != "" && index(marker, fence) == 1 && tail ~ /^[[:blank:]]*$/) {
            fence = ""
            if (selected) notes = notes $0 "\n"
            next
        }
    }
    fence != "" {
        if (selected) {
            notes = notes $0 "\n"
            if ($0 ~ /[^[:space:]]/) has_content = 1
        }
        next
    }
    !in_comment && /^##[[:blank:]]/ {
        selected = ($0 == heading)
        if (selected) count++
        next
    }
    {
        # Track markup across the whole file; only collect the selected section.
        text = note_text($0)
        if (selected) {
            notes = notes $0 "\n"
            if (text ~ /[^[:space:]]/ && text !~ /^ {0,3}#{1,6}([[:space:]]|$)/) has_content = 1
        }
    }
    END {
        if (count != 1) {
            printf "CHANGELOG.md at HEAD must contain exactly one heading: %s\n", heading > "/dev/stderr"
            exit 1
        }
        if (selected && in_comment) {
            printf "CHANGELOG.md at HEAD has an unclosed comment under %s\n", heading > "/dev/stderr"
            exit 1
        }
        if (selected && fence != "") {
            printf "CHANGELOG.md at HEAD has an unclosed code block under %s\n", heading > "/dev/stderr"
            exit 1
        }
        if (!has_content) {
            printf "CHANGELOG.md at HEAD has no release notes under %s\n", heading > "/dev/stderr"
            exit 1
        }
        printf "%s", notes
    }
'

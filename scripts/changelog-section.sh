#!/bin/sh
# Print the body of the CHANGELOG.md section for a version (no leading "v").
# Exits non-zero if the section is missing or empty.
#
#   scripts/changelog-section.sh 0.3.0
set -eu

version="${1:?usage: changelog-section.sh <version> [file]}"
file="${2:-CHANGELOG.md}"

body=$(awk -v v="$version" '
	/^## \[/ {
		if (found) exit
		if (index($0, "## [" v "]") == 1) { found = 1; next }
	}
	found { print }
' "$file")

if [ -z "$(printf '%s' "$body" | tr -d '[:space:]')" ]; then
	echo "no changelog entry for $version in $file" >&2
	exit 1
fi
printf '%s\n' "$body"

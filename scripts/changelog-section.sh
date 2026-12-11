#!/usr/bin/env bash
# Prints the body of one version section of CHANGELOG.md. Usage: changelog-section.sh <X.Y.Z>
set -euo pipefail

version="${1:?usage: changelog-section.sh <X.Y.Z>}"
root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
heading="## [${version}]"
printing=0
found=0

while IFS= read -r line; do
    if [ "${printing}" -eq 1 ] && [ "${line#\#\# \[}" != "${line}" ]; then
        break
    fi
    if [ "${printing}" -eq 1 ]; then
        printf '%s\n' "${line}"
    elif [ "${line#"${heading}"}" != "${line}" ]; then
        printing=1
        found=1
    fi
done < "${root_dir}/CHANGELOG.md"

if [ "${found}" -ne 1 ]; then
    echo "CHANGELOG.md has no section for ${version}" >&2
    exit 1
fi

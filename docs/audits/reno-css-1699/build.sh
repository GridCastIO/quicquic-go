#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo "usage: $0 NEW_BUILD_DIRECTORY" >&2
    exit 2
fi
audit=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$audit" rev-parse --show-toplevel)
base=09312a51bd9bc4990c43540f264544bbeda8e731
mkdir "$1"
output=$(cd "$1" && pwd -P)
mkdir "$output/stock-src" "$output/candidate-src"
for variant in stock candidate; do
    git -C "$root" archive "$base" | tar -xf - -C "$output/$variant-src"
done
(
    cd "$output/candidate-src"
    # Keep Git from treating an enclosing checkout as the patch target.
    export GIT_CEILING_DIRECTORIES="$output"
    git apply --check "$audit/candidate.patch"
    git apply "$audit/candidate.patch"
)
for variant in stock candidate; do
    (
        cd "$output/$variant-src"
        GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o "$output/$variant" "$audit/main.go"
    )
done
{
    printf '%s\n' "$base"
    go version
    go version -m "$output/stock" "$output/candidate"
} > "$output/build.txt"

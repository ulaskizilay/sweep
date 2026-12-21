#!/usr/bin/env bash
# Run the exact distributed binary under an ordinary user with a fresh home.
set -euo pipefail
binary=$1
version=$2
home_dir=$(mktemp -d)
trap 'rm -rf -- "$home_dir"' EXIT
export HOME="$home_dir"
unset XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_RUNTIME_DIR
test "$(id -u)" -ne 0
test "$("$binary" --version)" = "sweep $version"
"$binary" rules verify > /dev/null
"$binary" --json doctor > /dev/null
"$binary" --json clean --dry-run --only user-essentials > /dev/null

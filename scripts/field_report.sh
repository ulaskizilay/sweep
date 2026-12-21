#!/usr/bin/env bash
# Collects read-only evidence about the machine sweep is running on.
#
# Nothing here deletes, moves, or elevates. The output contains absolute paths,
# so read it before attaching it to an issue.
#
# Usage: scripts/field_report.sh [OUTPUT_DIR]
#   SWEEP=/path/to/sweep FIELD_RELEASE=V0.1.4 scripts/field_report.sh
set -uo pipefail
umask 077

sweep_bin=${SWEEP:-sweep}
out=${1:-field-report-$(date +%Y%m%d-%H%M%S)}
release=${FIELD_RELEASE:-unspecified}

if ! command -v "$sweep_bin" >/dev/null 2>&1; then
    echo "sweep not found; set SWEEP=/path/to/sweep" >&2
    exit 1
fi

if ! mkdir -- "$out" || ! mkdir -- "$out/raw"; then
    echo "cannot create $out" >&2
    exit 1
fi

# Records a command's stdout, stderr, and exit code. A failing command is data,
# not a reason to stop: the report should show what failed. stdout and stderr
# stay separate so a `--json` file remains parseable.
capture() {
    local name=$1
    shift
    "$@" >"$out/raw/$name.txt" 2>"$out/raw/$name.err"
    local code=$?
    printf '%s\n' "$code" >"$out/raw/$name.exit"
    if [ ! -s "$out/raw/$name.err" ]; then
        rm -f "$out/raw/$name.err"
    fi
    return 0
}

capture version "$sweep_bin" --version
capture doctor "$sweep_bin" doctor --json
capture rules-verify "$sweep_bin" rules verify
capture clean-dry-run "$sweep_bin" clean --dry-run --json
capture status "$sweep_bin" status --json
capture history "$sweep_bin" history --json --limit 5
capture uname uname -srm
capture os-release cat /etc/os-release
capture id id -u
capture mounts findmnt -rn -o TARGET,FSTYPE,OPTIONS
capture disk-usage df -hT
capture home-filesystem findmnt -n -T "$HOME" -o FSTYPE
capture binary-sha256 sha256sum -- "$(command -v "$sweep_bin")"

# The package count is enough to characterise the machine; the package list
# itself is noise and can be large.
{
    if command -v pacman >/dev/null 2>&1; then
        pacman -Qq 2>/dev/null | wc -l
    else
        echo "pacman not found"
    fi
} >"$out/raw/package-count.txt"

{
    echo "# sweep field report"
    echo
    echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "## Summary"
    echo
    printf 'Expected release: `%s`\n\n' "$release"
    echo '```'
    cat "$out/raw/version.txt"
    cat "$out/raw/uname.txt"
    echo '```'
    printf '\nHome mount filesystem: `%s`\n' "$(paste -sd, "$out/raw/home-filesystem.txt")"
    printf 'Binary SHA-256: `%s`\n' "$(cut -d ' ' -f 1 "$out/raw/binary-sha256.txt")"
    if [[ "$release" != unspecified && "$(cat "$out/raw/version.txt")" != "sweep ${release#V}" ]]; then
        printf '\nVersion mismatch. Keep this report for diagnosis.\n'
    fi
    printf '\n| Command | Exit |\n|---|---:|\n'
    for file in "$out"/raw/*.exit; do
        printf '| %s | %s |\n' "$(basename "$file" .exit)" "$(cat "$file")"
    done
    echo
    echo "## Attach"
    echo
    echo "Keep the raw directory private. Review the summary before sharing."
    echo "Attach only copies of the required evidence with paths and identifiers masked."
    echo
    echo "## Files"
    echo
    for file in "$out"/raw/*.txt; do
        echo "- \`raw/$(basename "$file")\`"
    done
} >"$out/report.md"

echo "wrote $out/report.md"
echo "review the paths under $out/raw before sharing"

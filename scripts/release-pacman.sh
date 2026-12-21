#!/usr/bin/env bash
# This script runs as root inside a fresh, disposable Arch container.
set -euo pipefail
version=$1
previous=$2
previous_version=${previous#sweep-cli-}
previous_version=${previous_version%%-*}

pacman-key --init
pacman-key --populate archlinux
pacman -Syu --noconfirm --needed archlinux-keyring
for key in /keys/sweep.gpg /keys/previous-sweep.gpg; do
    if [[ -f "$key" ]]; then
        fingerprint=$(gpg --show-keys --with-colons "$key" | awk -F: '$1 == "fpr" && !seen++ { print $10 }')
        test -n "$fingerprint"
        pacman-key --add "$key"
        pacman-key --lsign-key "$fingerprint"
    fi
done
cat >> /etc/pacman.conf <<'CONFIG'

[sweep]
SigLevel = Required DatabaseRequired
Server = file:///repo/$arch
CONFIG

useradd --create-home smoke
smoke() {
    runuser -u smoke -- bash /checks/release-smoke.sh /usr/bin/sweep "$1"
}
remove() {
    pacman -R --noconfirm sweep-cli
    if pacman -Q sweep-cli > /dev/null 2>&1 || [[ -e /usr/bin/sweep ]]; then
        echo "Sweep was not fully removed" >&2
        exit 1
    fi
}

packages=( sweep/sweep-cli )
if [[ "$3" == 2 ]]; then
    packages+=( sweep/sweep-cli-debug )
fi
pacman -Sy --noconfirm "${packages[@]}"
if [[ "$3" == 2 ]]; then
    test "$(pacman -Q sweep-cli-debug | cut -d ' ' -f2)" = "$(pacman -Q sweep-cli | cut -d ' ' -f2)"
    pacman -R --noconfirm sweep-cli-debug
fi
smoke "$version"
remove
pacman-key --verify "/repo/x86_64/$previous.sig" "/repo/x86_64/$previous"
pacman -U --noconfirm "/repo/x86_64/$previous"
smoke "$previous_version"
pacman -Su --noconfirm
smoke "$version"
remove
printf 'Verified fresh install, %s -> %s upgrade, and removal\n' "$previous_version" "$version"

#!/usr/bin/env bash
# Sign detached files and verify them in a separate public-only keyring.
set -euo pipefail

public_key=$1
shift
sign_home=$(mktemp -d)
verify_home=$(mktemp -d)
cleanup() {
    GNUPGHOME="$sign_home" gpgconf --kill all || true
    rm -rf -- "$sign_home" "$verify_home"
}
trap cleanup EXIT
gpg --homedir "$verify_home" --batch --import "$public_key"
mapfile -t fingerprints < <(
    gpg --homedir "$verify_home" --with-colons --list-keys |
        awk -F: '$1 == "pub" { wanted = 1 } $1 == "fpr" && wanted { print $10; wanted = 0 }'
)
test "${#fingerprints[@]}" -eq 1
fingerprint=${fingerprints[0]}
printf '%s\n' "$REPO_GPG_PRIVATE_KEY" | gpg --homedir "$sign_home" --batch --import
unset REPO_GPG_PRIVATE_KEY
for file in "$@"; do
    printf '%s\n' "$REPO_GPG_PASSPHRASE" |
        gpg --homedir "$sign_home" --batch --yes --pinentry-mode loopback \
            --passphrase-fd 0 --local-user "$fingerprint" --detach-sign --output "$file.sig" "$file"
    gpg --homedir "$verify_home" --batch --verify "$file.sig" "$file"
done

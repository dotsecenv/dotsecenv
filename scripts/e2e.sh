#!/bin/bash
#
# e2e.sh - End-to-end integration tests for dotsecenv
#
# This script does not require network access. Set up the environment with:
#   make build
#
# The Makefile handles:
# - Creating isolated HOME, GNUPGHOME, XDG_* directories
# - Deploying the dotsecenv binary
# - Setting all environment variables
# - Cleanup on completion
#
set -e

BIN="bin/dotsecenv"

# Ensure the binary is executable
chmod +x "$BIN"

echo "==> Generating test keys in $GNUPGHOME"

# Generate two test keys (passwordless for CI)
# User One uses the default P384; User Two uses ED25519 so vaults with
# mixed key types stay covered. RSA is legacy and opt-in.
# Keys expire in 2y by default (fine for ephemeral test keys)
"$BIN" identity create --name "Test User One" --email "test1@dotsecenv.com" --algo P384 --no-passphrase
"$BIN" identity create --name "Test User Two" --email "test2@dotsecenv.com" --algo ED25519 --no-passphrase

# Capture fingerprints
KEY1=$(gpg --list-keys --with-colons test1@dotsecenv.com | awk -F: '/^fpr:/{print $10; exit}')
KEY2=$(gpg --list-keys --with-colons test2@dotsecenv.com | awk -F: '/^fpr:/{print $10; exit}')

echo "==> Key 1: $KEY1"
echo "==> Key 2: $KEY2"

echo "==> Initializing vaults"
# Create test vault directories (XDG paths are already isolated)
mkdir -p "$XDG_DATA_HOME/dotsecenv" .dotsecenv
"$BIN" init config
"$BIN" init vault -v .dotsecenv/vault
"$BIN" init vault -v "$XDG_DATA_HOME/dotsecenv/vault"

echo "==> Running e2e tests"
# Identities are auto-added by secret store and secret share
"$BIN" login "$KEY2"

echo abc | "$BIN" secret store SEC1 -v 1
"$BIN" secret get SEC1
"$BIN" secret share SEC1 "$KEY1"
"$BIN" secret get SEC1

"$BIN" login "$KEY1"
echo abc | "$BIN" secret store SEC2 -v 1
"$BIN" secret share SEC2 "$KEY2"
"$BIN" secret get SEC2
"$BIN" secret get SEC1

"$BIN" validate

echo "==> Testing store after forget"
# KEY1 stores SEC3, shares it with KEY2, then forgets it. KEY2 stores it again,
# which encrypts the new value to KEY2 alone.
echo old-value | "$BIN" secret store SEC3 -v 1
"$BIN" secret share SEC3 "$KEY2"
"$BIN" secret forget SEC3 -v 1
"$BIN" login "$KEY2"
echo new-value | "$BIN" secret store SEC3 -v 1
"$BIN" validate

got=$("$BIN" secret get SEC3)
if [ "$got" != "new-value" ]; then
    echo "FAIL: expected new-value after storing over a forgotten secret, got: $got" >&2
    exit 1
fi

# KEY1 was a recipient only of the forgotten value. Both keys share this
# keyring, so GPG can still decrypt the new value; the forgotten one must never
# come back from get.
"$BIN" login "$KEY1"
got=$("$BIN" secret get SEC3)
if [ "$got" != "new-value" ]; then
    echo "FAIL: get returned a value from before the forget: $got" >&2
    exit 1
fi

# --all keeps the forgotten value in the history, marked as deleted.
history=$("$BIN" secret get SEC3 --all)
if ! echo "$history" | grep -q '\[deleted\]: old-value$' || ! echo "$history" | grep -q '): new-value$'; then
    echo "FAIL: --all should list new-value and mark old-value deleted, got:" >&2
    echo "$history" >&2
    exit 1
fi
echo "  store after forget tests passed" >&2

echo "==> Testing the warning for a key without a passphrase"

# The test keys have no passphrase. `secret get` warns about that only when a
# person is at a terminal: it checks /dev/tty, not stdout, so a run in a new
# session without a controlling terminal must stay quiet, and a run under a
# pseudo-terminal must warn.
if command -v setsid >/dev/null 2>&1; then
    output=$(setsid "$BIN" secret get SEC1 2>&1)
    if echo "$output" | grep -q "has no passphrase"; then
        echo "FAIL: Expected no warning without a terminal" >&2
        echo "Got: $output" >&2
        exit 1
    fi
    echo "  no warning without a terminal" >&2
else
    echo "  no-terminal check skipped (setsid not available, covered by unit tests)" >&2
fi

if script -qec true /dev/null >/dev/null 2>&1; then
    output=$(script -qec "$BIN secret get SEC1" /dev/null 2>&1)
elif script -q /dev/null true >/dev/null 2>&1; then
    output=$(script -q /dev/null "$BIN" secret get SEC1 2>&1)
else
    output=""
    echo "  terminal check skipped (script not available, covered by unit tests)" >&2
fi
if [ -n "$output" ]; then
    if ! echo "$output" | grep -q "has no passphrase"; then
        echo "FAIL: Expected a warning about the key without a passphrase" >&2
        echo "Got: $output" >&2
        exit 1
    fi
    if ! echo "$output" | grep -q "dotsecenv.com"; then
        echo "FAIL: Expected dotsecenv.com URL in warning" >&2
        echo "Got: $output" >&2
        exit 1
    fi
    echo "  warning shown at a terminal" >&2
fi

output=$("$BIN" vault doctor --json 2>&1 || true)
if ! echo "$output" | grep -q '"gpg_key_protection"'; then
    echo "FAIL: Expected vault doctor to report gpg_key_protection" >&2
    echo "Got: $output" >&2
    exit 1
fi
echo "  vault doctor reports key protection" >&2

echo "==> E2E tests passed"

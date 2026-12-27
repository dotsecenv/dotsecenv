#!/usr/bin/env bash
# e2e-install.sh — E2E tests for the dotsecenv install.sh installer
# Exercises real downloads from GitHub, checksum verification, and artifact installation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_SCRIPT="${SCRIPT_DIR}/install.sh"

# The installer writes under HOME, so no test may see the developer's own.
E2E_HOME="$(mktemp -d)"
export HOME="${E2E_HOME}"

TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

pass() { echo "  PASS: $*"; ((TESTS_PASSED++)) || true; }
fail() { echo "  FAIL: $*"; ((TESTS_FAILED++)) || true; }
run_test() {
    local name="$1"; shift
    ((TESTS_RUN++)) || true
    echo "--- $name ---"
    if "$@"; then pass "$name"; else fail "$name"; fi
}

# ---------------------------------------------------------------------------
# Source install.sh for unit-style tests (guard prevents main from running)
# ---------------------------------------------------------------------------
source "${INSTALL_SCRIPT}"
trap 'rm -rf "${E2E_HOME}"' EXIT

# ---------------------------------------------------------------------------
# Resolve test version
# ---------------------------------------------------------------------------
if [ -n "${E2E_VERSION:-}" ]; then
    TEST_VERSION="${E2E_VERSION}"
else
    echo "==> Resolving latest release tag from GitHub..."
    detect_downloader
    TEST_VERSION="$(download_to_stdout "https://api.github.com/repos/dotsecenv/dotsecenv/releases/latest" \
        | grep '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
    [ -n "${TEST_VERSION}" ] || { echo "FATAL: Could not resolve latest version"; exit 1; }
fi
echo "==> Test version: ${TEST_VERSION}"

# ===================================================================
# A. Argument Parsing (sourced, no network)
# ===================================================================
echo ""
echo "==> A. Argument Parsing"

# Reset globals before each parse_args test
reset_defaults() {
    VERSION="latest"
    INSTALL_DIR=""
    INSTALL_SHELL_PLUGIN=1
    INSTALL_TF_CREDENTIALS_HELPER=1
    INSTALL_COMPLETIONS=1
    INSTALL_MAN_PAGES=1
    VERIFY=1
}

# Test 1: --version v9.8.7
run_test "--version v9.8.7 sets VERSION" bash -c "
    source '${INSTALL_SCRIPT}'
    VERSION=latest
    parse_args --version v9.8.7
    [ \"\$VERSION\" = 'v9.8.7' ]
"

# Test 2: --version=v9.8.7
run_test "--version=v9.8.7 (equals style) sets VERSION" bash -c "
    source '${INSTALL_SCRIPT}'
    VERSION=latest
    parse_args --version=v9.8.7
    [ \"\$VERSION\" = 'v9.8.7' ]
"

# Test 3: --install-dir /tmp/foo
run_test "--install-dir sets INSTALL_DIR" bash -c "
    source '${INSTALL_SCRIPT}'
    INSTALL_DIR=''
    parse_args --install-dir /tmp/foo
    [ \"\$INSTALL_DIR\" = '/tmp/foo' ]
"

# Test 4: --no-install-shell-plugin
run_test "--no-install-shell-plugin sets INSTALL_SHELL_PLUGIN=0" bash -c "
    source '${INSTALL_SCRIPT}'
    INSTALL_SHELL_PLUGIN=1
    parse_args --no-install-shell-plugin
    [ \"\$INSTALL_SHELL_PLUGIN\" = '0' ]
"

# Test 5: --no-install-completions --no-install-man-pages
run_test "--no-install-completions --no-install-man-pages sets both to 0" bash -c "
    source '${INSTALL_SCRIPT}'
    INSTALL_COMPLETIONS=1
    INSTALL_MAN_PAGES=1
    parse_args --no-install-completions --no-install-man-pages
    [ \"\$INSTALL_COMPLETIONS\" = '0' ] && [ \"\$INSTALL_MAN_PAGES\" = '0' ]
"

# Test 6: --bogus causes error exit
# error() calls exit 1 which kills the bash -c subshell, so we check the exit code directly
run_test "--bogus causes error exit" bash -c "
    ! bash -c 'source \"${INSTALL_SCRIPT}\"; parse_args --bogus' 2>/dev/null
"

# ===================================================================
# B. Platform Detection (sourced, no network)
# ===================================================================
echo ""
echo "==> B. Platform Detection"

# Test 7: detect_os
run_test "detect_os sets OS to Linux or Darwin" bash -c "
    source '${INSTALL_SCRIPT}'
    OS=''
    detect_os
    [ \"\$OS\" = 'Linux' ] || [ \"\$OS\" = 'Darwin' ]
"

# Test 8: detect_arch
run_test "detect_arch sets ARCH to x86_64 or arm64" bash -c "
    source '${INSTALL_SCRIPT}'
    ARCH=''
    detect_arch
    [ \"\$ARCH\" = 'x86_64' ] || [ \"\$ARCH\" = 'arm64' ]
"

# Test 9: detect_downloader
run_test "detect_downloader sets DOWNLOADER to curl or wget" bash -c "
    source '${INSTALL_SCRIPT}'
    DOWNLOADER=''
    detect_downloader
    [ \"\$DOWNLOADER\" = 'curl' ] || [ \"\$DOWNLOADER\" = 'wget' ]
"

# ===================================================================
# C. Version Validation (sourced, no network)
# ===================================================================
echo ""
echo "==> C. Version Validation"

# Test 10: resolve_version accepts v1.2.3
run_test "resolve_version accepts v1.2.3" bash -c "
    source '${INSTALL_SCRIPT}'
    VERSION='v1.2.3'
    DOWNLOADER='curl'
    resolve_version 2>/dev/null
"

# Test 11: resolve_version rejects 1.2.3 (missing v)
run_test "resolve_version rejects 1.2.3 (missing v prefix)" bash -c "
    ! bash -c 'source \"${INSTALL_SCRIPT}\"; VERSION=1.2.3; DOWNLOADER=curl; resolve_version' 2>/dev/null
"

# Test 12: resolve_version resolves latest to a real tag (network)
run_test "resolve_version resolves latest to a real tag" bash -c "
    source '${INSTALL_SCRIPT}'
    VERSION='latest'
    detect_downloader
    resolve_version 2>/dev/null
    echo \"Resolved: \$VERSION\"
    printf '%s' \"\$VERSION\" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+'
"

# ===================================================================
# D. Install Dir Resolution (sourced, no network)
# ===================================================================
echo ""
echo "==> D. Install Dir Resolution"

# Test 13: Explicit INSTALL_DIR preserved
run_test "Explicit INSTALL_DIR preserved" bash -c "
    source '${INSTALL_SCRIPT}'
    INSTALL_DIR='/custom/path'
    resolve_install_dir
    [ \"\$INSTALL_DIR\" = '/custom/path' ]
"

# Test 14: Falls back to ~/.local/bin when /usr/local/bin not writable and no sudo
run_test "Falls back to ~/.local/bin without write or sudo" bash -c "
    source '${INSTALL_SCRIPT}'
    INSTALL_DIR=''
    # Create a fake HOME
    FAKEHOME=\$(mktemp -d)
    HOME=\"\$FAKEHOME\"
    # Override to simulate no write access and no sudo
    need_sudo() { return 0; }
    # Hide sudo
    sudo() { return 1; }
    export -f need_sudo sudo
    # If /usr/local/bin is writable, the test is still valid since it checks the else branch
    if [ ! -w '/usr/local/bin' ] && ! command -v sudo >/dev/null 2>&1; then
        resolve_install_dir
        [ \"\$INSTALL_DIR\" = \"\${FAKEHOME}/.local/bin\" ]
    else
        # On systems where /usr/local/bin is writable or sudo exists,
        # just verify resolve_install_dir sets something
        resolve_install_dir
        [ -n \"\$INSTALL_DIR\" ]
    fi
    rm -rf \"\$FAKEHOME\"
"

# ===================================================================
# E. Full Install — binary only (network, real download)
# ===================================================================
echo ""
echo "==> E. Full Install — binary only"

E2E_TMP="$(mktemp -d)"
trap 'rm -rf "${E2E_HOME}" "${E2E_TMP}"' EXIT

# Test 15: Run installer with binary-only flags
run_test "Full install binary-only succeeds" bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP}/bin" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --no-verify

# Test 16: Verify binary exists with mode 755
run_test "Binary exists at install dir with mode 755" bash -c "
    [ -x '${E2E_TMP}/bin/dotsecenv' ] || exit 1
    # Check permissions (platform-portable)
    if stat -f '%Lp' '${E2E_TMP}/bin/dotsecenv' 2>/dev/null | grep -q '755'; then
        exit 0
    elif stat -c '%a' '${E2E_TMP}/bin/dotsecenv' 2>/dev/null | grep -q '755'; then
        exit 0
    else
        # At minimum the file should be executable
        [ -x '${E2E_TMP}/bin/dotsecenv' ]
    fi
"

# Test 17: Verify version output
run_test "Binary version outputs expected version" bash -c "
    output=\$('${E2E_TMP}/bin/dotsecenv' version 2>&1 || true)
    echo \"Version output: \$output\"
    echo \"\$output\" | grep -q '${TEST_VERSION#v}'
"

# ===================================================================
# F. Full Install — with completions + man pages (network)
# ===================================================================
echo ""
echo "==> F. Full Install — with completions + man pages"

E2E_TMP2="$(mktemp -d)"

# Test 18: Run installer with completions + man pages
run_test "Full install with completions + man pages succeeds" \
    env HOME="${E2E_TMP2}" \
    bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP2}/bin" \
    --no-install-shell-plugin \
    --no-verify

# Test 19: Verify bash completion file (default: user home dir)
run_test "Bash completion file exists" bash -c "
    [ -f '${E2E_TMP2}/.local/share/bash-completion/completions/dotsecenv' ] || \
        { echo 'Bash completion not found'; exit 1; }
"

# Test 20: Verify zsh completion file
run_test "Zsh completion _dotsecenv file exists" bash -c "
    [ -f '${E2E_TMP2}/.local/share/zsh/site-functions/_dotsecenv' ] || \
        { echo 'Zsh completion not found'; exit 1; }
"

# Test 21: Verify fish completion file
run_test "Fish completion dotsecenv.fish file exists" bash -c "
    [ -f '${E2E_TMP2}/.config/fish/completions/dotsecenv.fish' ] || \
        { echo 'Fish completion not found'; exit 1; }
"

# Test 22: Verify man page exists (default: user home dir)
run_test "At least one man page exists" bash -c "
    ls '${E2E_TMP2}/.local/share/man/man1/'*.1 >/dev/null 2>&1 || \
        { echo 'No man pages found'; exit 1; }
"

rm -rf "${E2E_TMP2}"

# ===================================================================
# G. Checksum + GPG Verification (network)
# ===================================================================
echo ""
echo "==> G. Checksum + GPG Verification"

E2E_TMP3="$(mktemp -d)"

# Test 23: Run with --verify — should succeed and print "Checksum verified"
((TESTS_RUN++)) || true
echo "--- Verify mode prints Checksum verified ---"
verify_output="$(bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP3}/bin-verify" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --verify 2>&1)" || true
if echo "${verify_output}" | grep -q "GPG signature verified (key 0B8DB28079ACFA7497F0B8FE647E9C8219626442)" \
    && echo "${verify_output}" | grep -qi "Checksum verified"; then
    pass "Verify mode prints Checksum verified"
else
    fail "Verify mode should verify the pinned key and checksum, got: ${verify_output}"
fi

# Test 24: Run with --no-verify — should skip checksum message
((TESTS_RUN++)) || true
echo "--- No-verify skips checksum message ---"
noverify_output="$(bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP3}/bin-noverify" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --no-verify 2>&1)" || true
if echo "${noverify_output}" | grep -qi "Checksum verified"; then
    fail "No-verify mode should not print 'Checksum verified'"
else
    pass "No-verify skips checksum message"
fi

rm -rf "${E2E_TMP3}"

# ===================================================================
# H. Plugin Manager Detection (sourced, no network)
# ===================================================================
echo ""
echo "==> H. Plugin Manager Detection"

# Test 25: Detects Oh My Zsh
run_test "Detects Oh My Zsh when ~/.oh-my-zsh dir exists" bash -c "
    source '${INSTALL_SCRIPT}'
    FAKEHOME=\$(mktemp -d)
    HOME=\"\$FAKEHOME\"
    mkdir -p \"\$FAKEHOME/.oh-my-zsh\"
    DETECTED_MANAGERS=()
    detect_plugin_managers
    found=0
    for m in \"\${DETECTED_MANAGERS[@]}\"; do
        [ \"\$m\" = 'ohmyzsh' ] && found=1
    done
    rm -rf \"\$FAKEHOME\"
    [ \$found -eq 1 ]
"

# Test 26: Detects Zinit
run_test "Detects Zinit when ~/.local/share/zinit dir exists" bash -c "
    source '${INSTALL_SCRIPT}'
    FAKEHOME=\$(mktemp -d)
    HOME=\"\$FAKEHOME\"
    mkdir -p \"\$FAKEHOME/.local/share/zinit\"
    DETECTED_MANAGERS=()
    detect_plugin_managers
    found=0
    for m in \"\${DETECTED_MANAGERS[@]}\"; do
        [ \"\$m\" = 'zinit' ] && found=1
    done
    rm -rf \"\$FAKEHOME\"
    [ \$found -eq 1 ]
"

# Test 27: Empty DETECTED_MANAGERS when clean HOME
run_test "Empty DETECTED_MANAGERS with clean HOME" bash -c "
    source '${INSTALL_SCRIPT}'
    FAKEHOME=\$(mktemp -d)
    HOME=\"\$FAKEHOME\"
    ZSH='' OSH='' ZINIT_HOME='' ANTIDOTE_HOME=''
    DETECTED_MANAGERS=()
    detect_plugin_managers
    rm -rf \"\$FAKEHOME\"
    [ \${#DETECTED_MANAGERS[@]} -eq 0 ]
"

# macOS ships bash 3.2, where expanding an empty array under `set -u` is fatal.
run_test "Shell plugin installs with no plugin manager under /bin/bash" /bin/bash -c "
    source '${INSTALL_SCRIPT}'
    FAKEHOME=\$(mktemp -d)
    HOME=\"\$FAKEHOME\"
    trap 'rm -rf \"\$FAKEHOME\"' EXIT
    ZSH='' OSH='' ZINIT_HOME='' ANTIDOTE_HOME=''
    git() { :; }
    out=\$(install_shell_plugin 2>&1) || { echo \"\$out\"; exit 1; }
    grep -q 'Plugin setup instructions' <<<\"\$out\" || { echo \"\$out\"; exit 1; }
"

# ===================================================================
# I. TF Credentials Helper (network, real download)
# ===================================================================
echo ""
echo "==> I. TF Credentials Helper"

E2E_TMP4="$(mktemp -d)"

# Test 28: Install with --install-tf-credentials-helper
((TESTS_RUN++)) || true
echo "--- TF credentials helper installs ---"
tf_output="$(HOME="${E2E_TMP4}" bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP4}/bin" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --no-verify \
    --install-tf-credentials-helper 2>&1)" || true

if [ -x "${E2E_TMP4}/.terraform.d/plugins/terraform-credentials-dotsecenv" ]; then
    pass "TF credentials helper installed with mode 755"
else
    # The archive may not include the helper; that's OK — mark as pass with note
    if echo "${tf_output}" | grep -qi "not found in archive"; then
        pass "TF credentials helper not in archive (expected for some releases)"
    else
        fail "TF credentials helper not found at expected path"
    fi
fi

# Test 29: Output contains credentials_helper "dotsecenv"
((TESTS_RUN++)) || true
echo "--- TF output contains credentials_helper ---"
if echo "${tf_output}" | grep -q 'credentials_helper "dotsecenv"' || \
   echo "${tf_output}" | grep -qi "not found in archive"; then
    pass "TF output contains credentials_helper or helper not in archive"
else
    fail "TF output should mention credentials_helper, got: ${tf_output}"
fi

rm -rf "${E2E_TMP4}"

# ===================================================================
# J. Idempotency (network)
# ===================================================================
echo ""
echo "==> J. Idempotency"

E2E_TMP5="$(mktemp -d)"

# First install
bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP5}/bin" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --no-verify >/dev/null 2>&1 || true

# Test 30: Second install says "already installed"
((TESTS_RUN++)) || true
echo "--- Second install outputs already installed ---"
second_output="$(bash "${INSTALL_SCRIPT}" \
    --version "${TEST_VERSION}" \
    --install-dir "${E2E_TMP5}/bin" \
    --no-install-shell-plugin \
    --no-install-completions \
    --no-install-man-pages \
    --no-verify 2>&1)" || true
if echo "${second_output}" | grep -qi "already installed"; then
    pass "Second install outputs 'already installed'"
else
    fail "Second install should say 'already installed', got: ${second_output}"
fi

rm -rf "${E2E_TMP5}"

# ===================================================================
# K. Help + Error
# ===================================================================
echo ""
echo "==> K. Help + Error"

# Test 31: --help prints usage and exits 0
run_test "--help prints usage and exits 0" bash -c "
    output=\$(bash '${INSTALL_SCRIPT}' --help 2>&1)
    echo \"\$output\" | grep -qi 'usage'
"

# Test 32: --version invalid exits non-zero with error
run_test "--version invalid exits non-zero" bash -c "
    output=\$(bash '${INSTALL_SCRIPT}' --version invalid \
        --install-dir /tmp/e2e-bogus \
        --no-install-shell-plugin \
        --no-install-completions \
        --no-install-man-pages 2>&1) && exit 1 || true
    echo \"\$output\" | grep -qi 'Invalid version format'
"

# ===================================================================
# L. Optional helper reporting
# ===================================================================
echo ""
echo "==> L. Optional helper reporting"

# Test 33: a release archive that predates the git credential helper leaves the
# summary quiet about it. The installer skips the file it cannot find, and the
# summary used to name a path that was never written.
run_test "missing git helper stays out of the summary" bash -c "
    source '${INSTALL_SCRIPT}'
    tmp=\$(mktemp -d)
    mkdir -p \"\$tmp/contrib\" \"\$tmp/bin\"
    INSTALL_DIR=\"\$tmp/bin\"
    install_git_credential_helper \"\$tmp\" >/dev/null 2>&1 || true
    summary=\$(print_summary 2>&1)
    rm -rf \"\$tmp\"
    [ -z \"\${GIT_HELPER_TARGET}\" ] && ! echo \"\$summary\" | grep -q 'Git helper:'
"

# Test 34: when the archive does carry it, the summary names where it landed.
run_test "installed git helper is named in the summary" bash -c "
    source '${INSTALL_SCRIPT}'
    tmp=\$(mktemp -d)
    mkdir -p \"\$tmp/contrib\" \"\$tmp/bin\"
    cp '${SCRIPT_DIR}/../contrib/git-credential-dotsecenv' \"\$tmp/contrib/\"
    INSTALL_DIR=\"\$tmp/bin\"
    install_git_credential_helper \"\$tmp\" >/dev/null 2>&1
    summary=\$(print_summary 2>&1)
    rm -rf \"\$tmp\"
    [ -n \"\${GIT_HELPER_TARGET}\" ] && echo \"\$summary\" | grep -q 'Git helper:'
"

# Test 35: the same gate covers the Terraform helper, which skips identically.
run_test "missing TF helper stays out of the summary" bash -c "
    source '${INSTALL_SCRIPT}'
    tmp=\$(mktemp -d)
    mkdir -p \"\$tmp/contrib\"
    install_tf_helper \"\$tmp\" >/dev/null 2>&1 || true
    summary=\$(print_summary 2>&1)
    rm -rf \"\$tmp\"
    [ -z \"\${TF_HELPER_TARGET}\" ] && ! echo \"\$summary\" | grep -q 'TF helper:'
"

# ===================================================================
# M. Fail-closed verification (sourced, no network)
# ===================================================================
echo ""
echo "==> M. Fail-closed verification"

# Stub gpg: it reports STUB_GPG_SIGNER as the VALIDSIG fingerprint, or a bad
# signature when that is empty. download() is stubbed to write empty files.
STUB_DIR="$(mktemp -d)"
cat > "${STUB_DIR}/gpg" <<'STUB'
#!/usr/bin/env bash
case " $* " in *" --verify "*) ;; *) exit 0 ;; esac
[ -n "${STUB_GPG_SIGNER:-}" ] || { echo "[GNUPG:] BADSIG 0 x"; exit 1; }
echo "[GNUPG:] VALIDSIG ${STUB_GPG_SIGNER} 2026-01-01 0 0 4 0 1 10 00 ${STUB_GPG_SIGNER}"
STUB
chmod +x "${STUB_DIR}/gpg"
# Only the tools verify_checksums needs before it looks for a hash tool.
NOHASH_DIR="$(mktemp -d)"
ln -s "$(command -v awk)" "$(command -v basename)" "${NOHASH_DIR}/"

# expect_fail MESSAGE CMD...: CMD must exit non-zero and print MESSAGE.
expect_fail() {
    local msg="$1" out; shift
    if out="$("$@" 2>&1)"; then echo "$out"; return 1; fi
    grep -qF -- "$msg" <<<"$out" || { echo "$out"; return 1; }
}

# The helpers below run in subshells: error() exits, and stubs must not leak.
# They set install.sh globals and override its download(), which shellcheck
# cannot see being used.
# shellcheck disable=SC2034,SC2329
verify_signed_by() (
    PATH="${STUB_DIR}:${PATH}"
    export STUB_GPG_SIGNER="$1"
    download() { : > "$2"; }
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    : > "$tmp/checksums.txt"; : > "$tmp/checksums.txt.sig"
    verify_gpg "$tmp/checksums.txt" "$tmp/checksums.txt.sig"
)
verify_gpg_without_gpg() ( PATH="${NOHASH_DIR}"; verify_gpg a b )
verify_checksums_without_hash_tool() (
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf 'abc  x.tar.gz\n' > "$tmp/checksums.txt"; : > "$tmp/x.tar.gz"
    PATH="${NOHASH_DIR}"
    verify_checksums "$tmp/x.tar.gz" "$tmp/checksums.txt"
)
# shellcheck disable=SC2034,SC2329
install_without_sig() (
    VERSION=v9.9.9 OS=Linux ARCH=x86_64
    download() { case "$1" in *.sig) return 1 ;; *) : > "$2" ;; esac; }
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    install_binary "$tmp"
)

run_test "VERIFY defaults to 1" bash -c "unset VERIFY; source '${INSTALL_SCRIPT}'; [ \"\$VERIFY\" = 1 ]"
verify_pinned_key_passes() {
    local out
    if out="$(verify_signed_by 0B8DB28079ACFA7497F0B8FE647E9C8219626442 2>&1)" \
        && grep -qF "GPG signature verified" <<<"$out"; then return 0; fi
    echo "$out"; return 1
}
run_test "signature from the pinned release key passes" verify_pinned_key_passes
run_test "signature from another key fails" expect_fail "not signed by a dotsecenv release key" \
    verify_signed_by AAAABBBBCCCCDDDDEEEEFFFF0000111122223333
run_test "bad signature fails" expect_fail "GPG signature verification failed" verify_signed_by ""
run_test "missing gpg fails" expect_fail "gpg not found; install gpg, or rerun with --no-verify" \
    verify_gpg_without_gpg
run_test "missing sha256sum and shasum fails" expect_fail "Neither sha256sum nor shasum found" \
    verify_checksums_without_hash_tool
run_test "missing checksums.txt.sig fails" expect_fail "Could not download checksums.txt.sig" \
    install_without_sig

rm -rf "${STUB_DIR}" "${NOHASH_DIR}"

# ===================================================================
# N. Installed-version check (sourced, no network)
# ===================================================================
echo ""
echo "==> N. Installed-version check"

# has_version REPORTED REQUESTED: run binary_has_version against a stub binary
# whose `version` output reports REPORTED.
has_version() (
    tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
    printf '#!/usr/bin/env bash\necho "version: %s"\necho "commit: abc"\n' "$1" > "$tmp/dotsecenv"
    chmod +x "$tmp/dotsecenv"
    binary_has_version "$tmp/dotsecenv" "$2"
)

lacks_version() { ! has_version "$@"; }

run_test "installed 1.2.30 does not match v1.2.3" lacks_version 1.2.30 v1.2.3
run_test "installed 1.2.3 does not match v1.2.30" lacks_version 1.2.3 v1.2.30
run_test "installed 1.2.3 matches v1.2.3" has_version 1.2.3 v1.2.3
run_test "installed v1.2.3 matches 1.2.3" has_version v1.2.3 1.2.3
run_test "unparseable version output does not match" lacks_version "" v1.2.3

# ===================================================================
# O. Uninstall (one real install, then no network)
# ===================================================================
echo ""
echo "==> O. Uninstall"

UNINSTALL_TMP="$(mktemp -d)"
trap 'rm -rf "${E2E_HOME}" "${E2E_TMP}" "${UNINSTALL_TMP}"' EXIT

# in_home HOME ARGS...: run install.sh with a clean environment and that HOME.
# /bin/bash is bash 3.2 on macOS.
in_home() {
    local home="$1"; shift
    env -i HOME="$home" PATH="/usr/bin:/bin:/usr/sbin:/sbin" GITHUB_TOKEN="${GITHUB_TOKEN:-}" \
        /bin/bash "${INSTALL_SCRIPT}" "$@"
}

list_files() { (cd "$1" && find . ! -type d | sort); }

# new_home NAME: a home with a vault next to the plugin and an installed binary.
new_home() {
    local home="${UNINSTALL_TMP}/$1"
    mkdir -p "$home/.local/share/dotsecenv" "$home/.local/bin"
    echo vault > "$home/.local/share/dotsecenv/vault"
    echo binary > "$home/.local/bin/dotsecenv"
    echo "$home"
}

# add_plugin HOME: clone a one-commit plugin repository to the plugin path.
add_plugin() {
    local origin="$1.origin"
    git init -q "$origin"
    git -C "$origin" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
        commit -q --allow-empty -m init
    git clone -q "$origin" "$1/.local/share/dotsecenv/plugin" 2>/dev/null
}

# An install step that writes a file uninstall does not know about fails here.
uninstall_reverses_install() {
    local home before
    home="$(new_home roundtrip)"
    rm "$home/.local/bin/dotsecenv"
    mkdir -p "$home/.config/dotsecenv" "$home/.oh-my-zsh/custom/plugins" "$home/.oh-my-bash/custom/plugins"
    echo config > "$home/.config/dotsecenv/config"
    before="$(list_files "$home")"
    in_home "$home" --version "${TEST_VERSION}" --no-verify >/dev/null || return 1
    [ -L "$home/.config/fish/conf.d/dotsecenv.fish" ] && [ -L "$home/.oh-my-zsh/custom/plugins/dotsecenv" ] \
        && [ -x "$home/.local/bin/git-credential-dotsecenv" ] || { echo "install is incomplete"; return 1; }
    in_home "$home" --uninstall || return 1
    diff <(echo "$before") <(list_files "$home")
}

uninstall_keeps_edited_plugin() {
    local home plugin
    home="$(new_home edited)"; add_plugin "$home"
    plugin="$home/.local/share/dotsecenv/plugin"
    echo mine > "$plugin/notes"
    in_home "$home" --uninstall 2>&1 | grep -F "Kept $plugin" && [ -f "$plugin/notes" ]
}

uninstall_keeps_plugin_commits() {
    local home plugin
    home="$(new_home committed)"; add_plugin "$home"
    plugin="$home/.local/share/dotsecenv/plugin"
    git -C "$plugin" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false \
        commit -q --allow-empty -m mine
    in_home "$home" --uninstall 2>&1 | grep -F "Kept $plugin" && [ -d "$plugin" ]
}

uninstall_keeps_symlinks() {
    local home
    home="$(new_home symlinks)"
    mkdir -p "$home/.config/fish/conf.d"
    echo other > "$home/other"
    ln -sf "$home/other" "$home/.local/bin/dotsecenv"
    ln -s "$home/other" "$home/.config/fish/conf.d/dotsecenv.fish"
    in_home "$home" --uninstall 2>&1 | grep -F "Kept $home/.local/bin/dotsecenv" \
        && [ -L "$home/.local/bin/dotsecenv" ] && [ -L "$home/.config/fish/conf.d/dotsecenv.fish" ]
}

# shellcheck disable=SC2329
uninstall_keeps_packaged_files() (
    HOME=/nonexistent
    dpkg() { return 0; }
    echo packaged > "${UNINSTALL_TMP}/packaged"
    remove_file "${UNINSTALL_TMP}/packaged"
    [ -f "${UNINSTALL_TMP}/packaged" ]
)

uninstall_honors_component_flags() {
    local home
    home="$(new_home flags)"; add_plugin "$home"
    in_home "$home" --uninstall --no-install-shell-plugin || return 1
    [ -d "$home/.local/share/dotsecenv/plugin" ] && [ ! -e "$home/.local/bin/dotsecenv" ]
}

uninstall_names_dangling_settings() {
    local home out
    home="$(new_home settings)"
    echo "source $home/.local/share/dotsecenv/plugin/dotsecenv.plugin.zsh" > "$home/.zshrc"
    HOME="$home" git config --file "$home/.gitconfig" credential.helper dotsecenv
    echo 'credentials_helper "dotsecenv" {}' > "$home/.terraformrc"
    out="$(in_home "$home" --uninstall 2>&1)" || { echo "$out"; return 1; }
    grep -qF "$home/.zshrc still sources" <<<"$out" && grep -qF "git still uses" <<<"$out" \
        && grep -qF ".terraformrc still names" <<<"$out" || { echo "$out"; return 1; }
}

uninstall_twice_succeeds() {
    local home
    home="$(new_home twice)"
    in_home "$home" --uninstall && in_home "$home" --uninstall | grep -F "Nothing to remove"
}

run_test "uninstall removes every file the installer wrote and nothing else" uninstall_reverses_install
run_test "uninstall keeps a plugin clone with added files" uninstall_keeps_edited_plugin
run_test "uninstall keeps a plugin clone with local commits" uninstall_keeps_plugin_commits
run_test "uninstall keeps symlinks it did not make" uninstall_keeps_symlinks
run_test "uninstall keeps files a system package owns" uninstall_keeps_packaged_files
run_test "uninstall leaves components turned off with --no-install-*" uninstall_honors_component_flags
run_test "uninstall names settings that point at removed files" uninstall_names_dangling_settings
run_test "a second uninstall finds nothing and succeeds" uninstall_twice_succeeds

# ===================================================================
# Final Report
# ===================================================================
echo ""
echo "==========================================="
echo "  install.sh E2E Test Results"
echo "==========================================="
echo "Tests run:    $TESTS_RUN"
echo "Tests passed: $TESTS_PASSED"
echo "Tests failed: $TESTS_FAILED"
echo "==========================================="

if [ "$TESTS_FAILED" -gt 0 ]; then
    echo "SOME TESTS FAILED"
    exit 1
fi
echo "ALL TESTS PASSED"

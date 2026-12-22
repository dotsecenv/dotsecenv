#!/usr/bin/env bash
# Tests for install.sh. Offline: a stub `git clone` copies this checkout.
#
# Usage: ./tests/test_install.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PLUGIN_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
REAL_GIT="$(command -v git)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PASSED=0
FAILED=0

# Stub git: `clone` copies the local plugin directory, everything else runs real git.
mkdir -p "$WORK_DIR/bin"
cat >"$WORK_DIR/bin/git" <<EOF
#!/usr/bin/env bash
if [[ "\$1" == clone ]]; then
    dest="\${!#}"
    mkdir -p "\$dest" && cp -R "$PLUGIN_DIR/." "\$dest/"
    exit
fi
exec "$REAL_GIT" "\$@"
EOF
chmod +x "$WORK_DIR/bin/git"

fail() {
    echo "  FAIL: $*"
    FAILED=$((FAILED + 1))
}

# Fresh HOME for each test; sets T_HOME, DATA, NEW.
setup() {
    T_HOME="$(mktemp -d "$WORK_DIR/home.XXXXXX")"
    DATA="$T_HOME/.local/share/dotsecenv"
    NEW="$DATA/plugin"
    mkdir -p "$DATA" "$T_HOME/.config/fish"
    echo "secret vault data" >"$DATA/vault"
}

run_installer() {
    env -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u ZDOTDIR \
        HOME="$T_HOME" PATH="$WORK_DIR/bin:$PATH" \
        "$BASH" "$PLUGIN_DIR/install.sh" "$@" >"$WORK_DIR/out.log" 2>&1 ||
        fail "install.sh $* exited non-zero: $(cat "$WORK_DIR/out.log")"
}

# Old layout as written by earlier versions of install.sh: copies plus rc lines.
make_legacy_copy_install() {
    local f
    for f in dotsecenv.plugin.bash dotsecenv.plugin.zsh _dotsecenv_core.sh; do
        cp "$PLUGIN_DIR/$f" "$DATA/$f"
    done
    cp "$PLUGIN_DIR/conf.d/dotsecenv.fish" "$DATA/dotsecenv.fish"
    printf '\n# dotsecenv shell plugin\nsource "%s"\n' "$DATA/dotsecenv.plugin.bash" >>"$T_HOME/.bashrc"
    printf '\n# dotsecenv shell plugin\nsource "%s"\n' "$DATA/dotsecenv.plugin.zsh" >>"$T_HOME/.zshrc"
    printf '\n# dotsecenv shell plugin\nsource "%s"\n' "$DATA/dotsecenv.fish" >>"$T_HOME/.config/fish/config.fish"
}

# Every file under HOME with its checksum, to show a run changed nothing.
snapshot_home() {
    (cd "$T_HOME" && find . -type f -print0 | sort -z | xargs -0 shasum)
}

# Runs install.sh, expecting exit 1 with a pointer to the upgrade file and HOME untouched.
assert_refused() {
    local before status=0
    before="$(snapshot_home)"
    env -u XDG_DATA_HOME -u XDG_CONFIG_HOME -u ZDOTDIR \
        HOME="$T_HOME" PATH="$WORK_DIR/bin:$PATH" \
        "$BASH" "$PLUGIN_DIR/install.sh" "$@" >"$WORK_DIR/out.log" 2>&1 || status=$?
    [[ $status -eq 1 ]] || fail "install.sh $* exited $status, want 1"
    grep -qF ".releasetools/mind-the-diff/0.13.0.md" "$WORK_DIR/out.log" || fail "no upgrade pointer: $(cat "$WORK_DIR/out.log")"
    [[ "$(snapshot_home)" == "$before" ]] || fail "install.sh $* changed files under HOME"
}

assert_vault() {
    [[ "$(cat "$DATA/vault" 2>/dev/null)" == "secret vault data" ]] || fail "vault is gone or changed"
}

assert_no_legacy_files() {
    local f
    for f in dotsecenv.plugin.bash dotsecenv.plugin.zsh dotsecenv.fish _dotsecenv_core.sh; do
        [[ ! -e "$DATA/$f" ]] || fail "$DATA/$f still present"
    done
}

run_test() {
    local name="$1" before=$FAILED
    echo "- $name"
    setup
    "$name"
    if [[ $FAILED -eq $before ]]; then
        PASSED=$((PASSED + 1))
    fi
}

test_install_refuses_legacy_install() {
    make_legacy_copy_install
    assert_refused
}

test_uninstall_refuses_legacy_install() {
    make_legacy_copy_install
    assert_refused --uninstall
}

test_uninstall_keeps_vault_next_to_new_install() {
    run_installer
    [[ -f "$NEW/dotsecenv.plugin.zsh" ]] || fail "plugin not installed to $NEW"
    assert_no_legacy_files
    run_installer --uninstall
    assert_vault
    [[ ! -e "$NEW" ]] || fail "$NEW still present"
}

test_uninstall_keeps_unknown_files_in_plugin_dir() {
    run_installer
    echo "keep" >"$NEW/vault"
    run_installer --uninstall
    [[ "$(cat "$NEW/vault" 2>/dev/null)" == "keep" ]] || fail "unknown file in $NEW removed"
    [[ ! -e "$NEW/dotsecenv.plugin.zsh" ]] || fail "plugin file still present"
}

test_uninstall_removes_only_installer_rc_lines() {
    local user_lines rc
    # shellcheck disable=SC2016 # literal rc lines
    user_lines='eval "$(dotsecenv completion zsh)"
export DOTSECENV_CONFIG="$HOME/.config/dotsecenv/config"
alias dsv="dotsecenv secret get"
# dotsecenv shell plugin
echo "user line under a lookalike marker"'
    printf '%s\n' "$user_lines" >"$T_HOME/.zshrc"
    run_installer
    printf '%s\n' "$user_lines" >>"$T_HOME/.zshrc"
    run_installer --uninstall
    for rc in "$T_HOME/.bashrc" "$T_HOME/.config/fish/config.fish"; do
        ! grep -q . "$rc" || fail "$rc not emptied: $(cat "$rc")"
    done
    rc="$T_HOME/.zshrc"
    [[ "$(grep -v '^$' "$rc")" == "$user_lines"$'\n'"$user_lines" ]] || fail "user lines changed: $(cat "$rc")"
}

echo "install.sh tests"
run_test test_install_refuses_legacy_install
run_test test_uninstall_refuses_legacy_install
run_test test_uninstall_keeps_vault_next_to_new_install
run_test test_uninstall_keeps_unknown_files_in_plugin_dir
run_test test_uninstall_removes_only_installer_rc_lines

echo "Passed: $PASSED, Failed: $FAILED"
[[ $FAILED -eq 0 ]]

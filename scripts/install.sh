#!/usr/bin/env bash
set -euo pipefail

# dotsecenv universal installer
# Usage:
#   curl -fsSL https://get.dotsecenv.com/install.sh | bash -s -- --version v1.2.3
#   curl -fsSL https://raw.githubusercontent.com/dotsecenv/dotsecenv/main/scripts/install.sh | bash

readonly GITHUB_ORG="dotsecenv"
readonly GITHUB_REPO="dotsecenv"
readonly GPG_KEY_URL="https://get.dotsecenv.com/key.asc"
readonly RETRACTED_URL="https://get.dotsecenv.com/retracted.txt"
# Primary fingerprints of the release signing keys; checksums.txt.sig must come
# from one of them. The second key signed releases up to v0.6.3. action.yml
# sources this script and uses the same check.
readonly RELEASE_KEY_FINGERPRINTS="0B8DB28079ACFA7497F0B8FE647E9C8219626442 E60A1740BAEF49284D22EA7D3C376348F0921C59"
# action.yml sets its own hint.
readonly NO_VERIFY_HINT="${NO_VERIFY_HINT:-rerun with --no-verify (or VERIFY=0) to install without verification}"

# ---------------------------------------------------------------------------
# Color setup (conditional on tty)
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[0;33m'
    BLUE='\033[0;34m'
    BOLD='\033[1m'
    RESET='\033[0m'
else
    RED=''
    GREEN=''
    YELLOW=''
    BLUE=''
    BOLD=''
    RESET=''
fi

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
info()    { printf "${BLUE}==>${RESET} %s\n" "$*"; }
success() { printf "${GREEN}==>${RESET} %s\n" "$*"; }
warn()    { printf "${YELLOW}warning:${RESET} %s\n" "$*" >&2; }
error()   { printf "${RED}error:${RESET} %s\n" "$*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Defaults (overridable via env vars)
# ---------------------------------------------------------------------------
VERSION="${VERSION:-latest}"
INSTALL_DIR="${INSTALL_DIR:-}"
INSTALL_SHELL_PLUGIN="${INSTALL_SHELL_PLUGIN:-1}"
INSTALL_TF_CREDENTIALS_HELPER="${INSTALL_TF_CREDENTIALS_HELPER:-1}"
INSTALL_GIT_CREDENTIALS_HELPER="${INSTALL_GIT_CREDENTIALS_HELPER:-1}"
INSTALL_COMPLETIONS="${INSTALL_COMPLETIONS:-1}"
INSTALL_MAN_PAGES="${INSTALL_MAN_PAGES:-1}"
SYSTEM_INSTALL="${SYSTEM_INSTALL:-0}"
VERIFY="${VERIFY:-1}"
UNINSTALL=0

# Share dir for --system installs. macOS SIP prevents writes to /usr/share.
SHARE_PREFIX="/usr/share"
if [ "$(uname -s)" = "Darwin" ]; then SHARE_PREFIX="/usr/local/share"; fi

TMPDIR_ROOT=""
GNUPG_TMP=""

# Where the optional helpers actually landed. Empty means nothing was written,
# either because the component was turned off or because the release archive
# did not carry it, so the summary can report what is on disk rather than what
# was asked for.
TF_HELPER_TARGET=""
GIT_HELPER_TARGET=""

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------
cleanup() {
    local dir
    for dir in "${TMPDIR_ROOT}" "${GNUPG_TMP}"; do
        if [ -n "${dir}" ] && [ -d "${dir}" ]; then
            rm -rf "${dir}"
        fi
    done
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Utility: sudo helpers
# ---------------------------------------------------------------------------
need_sudo() {
    local dir="$1"
    # Walk up to nearest existing ancestor to check writability
    while [ ! -d "$dir" ]; do
        dir="$(dirname "$dir")"
    done
    [ ! -w "$dir" ]
}

maybe_sudo() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        error "Root privileges required but sudo is not available"
    fi
}

# ---------------------------------------------------------------------------
# Utility: download helpers
# ---------------------------------------------------------------------------
DOWNLOADER=""

detect_downloader() {
    if command -v curl >/dev/null 2>&1; then
        DOWNLOADER="curl"
    elif command -v wget >/dev/null 2>&1; then
        DOWNLOADER="wget"
    else
        error "Either curl or wget is required"
    fi
}

download() {
    local url="$1" dest="$2"
    case "${DOWNLOADER}" in
        curl) curl -fsSL -o "$dest" "$url" ;;
        wget) wget -qO "$dest" "$url" ;;
    esac
}

download_to_stdout() {
    local url="$1"
    case "${DOWNLOADER}" in
        curl)
            if [ -n "${GITHUB_TOKEN:-}" ]; then
                curl -fsSL -H "Authorization: token ${GITHUB_TOKEN}" "$url"
            else
                curl -fsSL "$url"
            fi
            ;;
        wget)
            if [ -n "${GITHUB_TOKEN:-}" ]; then
                wget -qO- --header="Authorization: token ${GITHUB_TOKEN}" "$url"
            else
                wget -qO- "$url"
            fi
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Platform detection
# ---------------------------------------------------------------------------
OS=""
ARCH=""

detect_os() {
    local uname_s
    uname_s="$(uname -s)"
    case "${uname_s}" in
        Linux*)  OS="Linux" ;;
        Darwin*) OS="Darwin" ;;
        *)       error "Unsupported operating system: ${uname_s}" ;;
    esac
}

detect_arch() {
    local uname_m
    uname_m="$(uname -m)"
    case "${uname_m}" in
        x86_64|amd64)  ARCH="x86_64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *)             error "Unsupported architecture: ${uname_m}" ;;
    esac
}

# ---------------------------------------------------------------------------
# Version resolution
# ---------------------------------------------------------------------------
resolve_version() {
    if [ "${VERSION}" = "latest" ]; then
        info "Resolving latest version from GitHub..."
        local api_url="https://api.github.com/repos/${GITHUB_ORG}/${GITHUB_REPO}/releases/latest"
        local response
        response="$(download_to_stdout "${api_url}")" || error "Failed to fetch latest release info"
        VERSION="$(printf '%s' "$response" | grep '"tag_name"' | sed -E 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/')"
        [ -n "${VERSION}" ] || error "Could not determine latest version"
    fi

    # Validate version format (vX.Y.Z)
    if ! printf '%s' "${VERSION}" | grep -qE '^v[0-9]+\.[0-9]+\.[0-9]+'; then
        error "Invalid version format: ${VERSION} (expected vX.Y.Z)"
    fi

    info "Version: ${VERSION}"
}

# ---------------------------------------------------------------------------
# Retraction check
# ---------------------------------------------------------------------------
# Refuse to install versions listed at get.dotsecenv.com/retracted.txt.
# The file is packages/retracted.txt in the dotsecenv repository, which
# `make lint` keeps equal to go.mod's `retract` block.
# Format: one "VERSION<TAB>REASON" line per retracted version.
# There is no override flag: retracted means retracted. If you genuinely
# need a retracted binary for forensic / replay use, download it
# manually with full awareness of the retraction.
# If the list cannot be fetched (offline, 404), warn and proceed — we
# don't want to block installs when the dotsecenv.com side is down.
check_retracted() {
    local list reason
    if ! list="$(download_to_stdout "${RETRACTED_URL}" 2>/dev/null)"; then
        warn "Could not fetch retraction list (${RETRACTED_URL}); proceeding without check"
        return 0
    fi

    reason="$(printf '%s' "$list" | awk -F'\t' -v v="${VERSION}" '$1 == v { sub(/^[[:space:]]*\/\/[[:space:]]*/, "", $2); print $2; exit }')"
    if [ -n "$reason" ]; then
        printf "${RED}error:${RESET} %s has been retracted: %s\n" "${VERSION}" "$reason" >&2
        exit 1
    fi
}

# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------
verify_checksums() {
    local archive="$1" checksums_file="$2"

    info "Verifying SHA256 checksum..."
    local expected actual archive_name
    archive_name="$(basename "$archive")"
    expected="$(awk -v name="${archive_name}" '$2 == name {print $1}' "$checksums_file")"
    [ -n "$expected" ] || error "Checksum not found for ${archive_name}"

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
    else
        error "Neither sha256sum nor shasum found; install one, or ${NO_VERIFY_HINT}"
    fi

    if [ "$expected" != "$actual" ]; then
        error "Checksum mismatch: expected ${expected}, got ${actual}"
    fi
    success "Checksum verified"
}

verify_gpg() {
    local checksums_file="$1" signature_file="$2"

    command -v gpg >/dev/null 2>&1 || error "gpg not found; install gpg, or ${NO_VERIFY_HINT}"

    info "Verifying GPG signature..."
    # A fresh mktemp dir keeps gpg-agent's socket path short; cleanup() removes it.
    local status signers fpr
    GNUPG_TMP="$(mktemp -d)"

    download "${GPG_KEY_URL}" "${GNUPG_TMP}/key.asc" || error "Could not download the release key from ${GPG_KEY_URL}"
    gpg --homedir "${GNUPG_TMP}" --batch --quiet --import "${GNUPG_TMP}/key.asc" 2>/dev/null \
        || error "Could not import the release key from ${GPG_KEY_URL}"
    status="$(gpg --homedir "${GNUPG_TMP}" --batch --status-fd 1 --verify "$signature_file" "$checksums_file" 2>/dev/null)" \
        || error "GPG signature verification failed for checksums.txt; ${NO_VERIFY_HINT}"

    # VALIDSIG's last field is the signing key's primary fingerprint.
    signers="$(printf '%s\n' "$status" | awk '$1 == "[GNUPG:]" && $2 == "VALIDSIG" { print $NF }')"
    for fpr in ${RELEASE_KEY_FINGERPRINTS}; do
        if printf '%s\n' "$signers" | grep -qxF "$fpr"; then
            success "GPG signature verified (key ${fpr})"
            return 0
        fi
    done
    error "checksums.txt is not signed by a dotsecenv release key (signer: ${signers:-none}); ${NO_VERIFY_HINT}"
}

# ---------------------------------------------------------------------------
# Binary installation
# ---------------------------------------------------------------------------
resolve_install_dir() {
    if [ -n "${INSTALL_DIR}" ]; then
        return
    fi

    if [ "${SYSTEM_INSTALL}" -eq 1 ]; then
        INSTALL_DIR="/usr/local/bin"
    else
        INSTALL_DIR="${HOME}/.local/bin"
    fi
}

# binary_has_version BINARY VERSION: true when the "version:" line of
# `BINARY version` equals VERSION exactly, ignoring a leading v on either side.
binary_has_version() {
    local reported
    reported="$("$1" version 2>/dev/null | awk '$1 == "version:" { print $2; exit }')" || true
    [ -n "${reported}" ] && [ "${reported#v}" = "${2#v}" ]
}

install_binary() {
    local tmp_dir="$1"
    local archive_name="dotsecenv_${VERSION#v}_${OS}_${ARCH}.tar.gz"
    local archive_url="https://github.com/${GITHUB_ORG}/${GITHUB_REPO}/releases/download/${VERSION}/${archive_name}"
    local checksums_url="https://github.com/${GITHUB_ORG}/${GITHUB_REPO}/releases/download/${VERSION}/checksums.txt"
    local signature_url="https://github.com/${GITHUB_ORG}/${GITHUB_REPO}/releases/download/${VERSION}/checksums.txt.sig"

    info "Downloading dotsecenv ${VERSION} for ${OS}/${ARCH}..."
    download "${archive_url}" "${tmp_dir}/${archive_name}"

    if [ "${VERIFY}" = "1" ]; then
        download "${checksums_url}" "${tmp_dir}/checksums.txt"
        download "${signature_url}" "${tmp_dir}/checksums.txt.sig" 2>/dev/null \
            || error "Could not download checksums.txt.sig for ${VERSION}; ${NO_VERIFY_HINT}"
        verify_gpg "${tmp_dir}/checksums.txt" "${tmp_dir}/checksums.txt.sig"
        verify_checksums "${tmp_dir}/${archive_name}" "${tmp_dir}/checksums.txt"
    fi

    info "Extracting archive..."
    tar -xzf "${tmp_dir}/${archive_name}" -C "${tmp_dir}"

    if [ -x "${INSTALL_DIR}/dotsecenv" ] && binary_has_version "${INSTALL_DIR}/dotsecenv" "${VERSION}"; then
        success "dotsecenv ${VERSION} is already installed"
        return 0
    fi

    info "Installing binary to ${INSTALL_DIR}..."
    mkdir -p "${INSTALL_DIR}" 2>/dev/null || true
    if need_sudo "${INSTALL_DIR}"; then
        maybe_sudo install -m 755 "${tmp_dir}/dotsecenv" "${INSTALL_DIR}/dotsecenv"
    else
        install -m 755 "${tmp_dir}/dotsecenv" "${INSTALL_DIR}/dotsecenv"
    fi

    # Verify installation
    if [ -x "${INSTALL_DIR}/dotsecenv" ]; then
        success "Installed dotsecenv to ${INSTALL_DIR}/dotsecenv"
    else
        error "Installation failed: binary not found at ${INSTALL_DIR}/dotsecenv"
    fi

    # Check PATH
    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            warn "${INSTALL_DIR} is not in your PATH"
            warn "Add this to your shell profile:"
            warn "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

# ---------------------------------------------------------------------------
# Completions
# ---------------------------------------------------------------------------
is_system_install() {
    [ "${SYSTEM_INSTALL}" -eq 1 ]
}

# Where each component goes. The install steps and uninstall both read these.
resolve_component_dirs() {
    if is_system_install; then
        BASH_COMP_DIR="${SHARE_PREFIX}/bash-completion/completions"
        ZSH_COMP_DIR="${SHARE_PREFIX}/zsh/site-functions"
        FISH_COMP_DIR="${SHARE_PREFIX}/fish/vendor_completions.d"
        MAN_DIR="/usr/local/share/man/man1"
        PLUGIN_DIR="${SHARE_PREFIX}/dotsecenv/plugin"
        TF_PLUGIN_DIR="${SHARE_PREFIX}/terraform/plugins"
    else
        BASH_COMP_DIR="${HOME}/.local/share/bash-completion/completions"
        ZSH_COMP_DIR="${HOME}/.local/share/zsh/site-functions"
        FISH_COMP_DIR="${HOME}/.config/fish/completions"
        MAN_DIR="${HOME}/.local/share/man/man1"
        PLUGIN_DIR="${HOME}/.local/share/dotsecenv/plugin"
        TF_PLUGIN_DIR="${HOME}/.terraform.d/plugins"
    fi
    OMZ_PLUGIN_LINK="${ZSH_CUSTOM:-${ZSH:-${HOME}/.oh-my-zsh}/custom}/plugins/dotsecenv"
    OMB_PLUGIN_LINK="${OSH:-${HOME}/.oh-my-bash}/custom/plugins/dotsecenv"
}

install_completions() {
    local tmp_dir="$1"

    info "Installing shell completions..."
    resolve_component_dirs

    local installed=0
    for shell_type in bash zsh fish; do
        local src_file="${tmp_dir}/completions/dotsecenv.${shell_type}"
        [ -f "$src_file" ] || continue

        local dest_dir
        case "${shell_type}" in
            bash) dest_dir="${BASH_COMP_DIR}" ;;
            zsh)  dest_dir="${ZSH_COMP_DIR}" ;;
            fish) dest_dir="${FISH_COMP_DIR}" ;;
        esac

        local dest_file="${dest_dir}/dotsecenv"
        [ "${shell_type}" = "zsh" ] && dest_file="${dest_dir}/_dotsecenv"
        [ "${shell_type}" = "fish" ] && dest_file="${dest_dir}/dotsecenv.fish"

        if need_sudo "${dest_dir}" 2>/dev/null; then
            maybe_sudo mkdir -p "${dest_dir}"
            maybe_sudo cp "${src_file}" "${dest_file}"
        else
            mkdir -p "${dest_dir}"
            cp "${src_file}" "${dest_file}"
        fi
        installed=1
    done

    if [ "${installed}" -eq 1 ]; then
        success "Shell completions installed"
    else
        warn "No completion files found in archive"
    fi
}

# ---------------------------------------------------------------------------
# Man pages
# ---------------------------------------------------------------------------
install_man_pages() {
    local tmp_dir="$1"

    info "Installing man pages..."
    resolve_component_dirs

    local found=0
    for man_file in "${tmp_dir}"/man/man1/*.1; do
        [ -f "$man_file" ] || continue
        found=1

        if need_sudo "${MAN_DIR}" 2>/dev/null; then
            maybe_sudo mkdir -p "${MAN_DIR}"
            maybe_sudo cp "${man_file}" "${MAN_DIR}/"
        else
            mkdir -p "${MAN_DIR}"
            cp "${man_file}" "${MAN_DIR}/"
        fi
    done

    if [ "${found}" -eq 1 ]; then
        success "Man pages installed"
    else
        warn "No man pages found in archive"
    fi
}

# ---------------------------------------------------------------------------
# Plugin manager detection
# ---------------------------------------------------------------------------
DETECTED_MANAGERS=()

detect_plugin_managers() {
    # Oh My Zsh
    local omz_dir="${ZSH:-${HOME}/.oh-my-zsh}"
    if [ -d "${omz_dir}" ]; then
        DETECTED_MANAGERS+=("ohmyzsh")
    fi

    # Zinit
    local zinit_dir="${ZINIT_HOME:-${HOME}/.local/share/zinit}"
    if [ -d "${zinit_dir}" ]; then
        DETECTED_MANAGERS+=("zinit")
    fi

    # Antidote
    local antidote_dir="${ANTIDOTE_HOME:-${HOME}/.antidote}"
    if [ -d "${antidote_dir}" ]; then
        DETECTED_MANAGERS+=("antidote")
    fi

    # Oh My Bash
    local omb_dir="${OSH:-${HOME}/.oh-my-bash}"
    if [ -d "${omb_dir}" ]; then
        DETECTED_MANAGERS+=("ohmybash")
    fi

    # Fisher (fish)
    if [ -f "${HOME}/.config/fish/functions/fisher.fish" ]; then
        DETECTED_MANAGERS+=("fisher")
    fi

    # Oh My Fish
    if [ -d "${HOME}/.local/share/omf" ]; then
        DETECTED_MANAGERS+=("ohmyfish")
    fi
}

# ---------------------------------------------------------------------------
# Shell plugin installation
# ---------------------------------------------------------------------------
install_shell_plugin() {
    info "Installing shell plugin..."
    detect_plugin_managers

    local plugin_repo="https://github.com/${GITHUB_ORG}/plugin.git"
    resolve_component_dirs
    local instructions=()

    # Clone plugin
    if need_sudo "${PLUGIN_DIR}" 2>/dev/null || need_sudo "$(dirname "${PLUGIN_DIR}")" 2>/dev/null; then
        if [ -d "${PLUGIN_DIR}" ]; then
            info "Plugin already installed, updating..."
            maybe_sudo git -C "${PLUGIN_DIR}" pull --quiet 2>/dev/null || true
        else
            maybe_sudo mkdir -p "$(dirname "${PLUGIN_DIR}")"
            maybe_sudo git clone --quiet "${plugin_repo}" "${PLUGIN_DIR}"
        fi
    else
        if [ -d "${PLUGIN_DIR}" ]; then
            info "Plugin already installed, updating..."
            git -C "${PLUGIN_DIR}" pull --quiet 2>/dev/null || true
        else
            mkdir -p "$(dirname "${PLUGIN_DIR}")"
            git clone --quiet "${plugin_repo}" "${PLUGIN_DIR}"
        fi
    fi
    success "Plugin installed to ${PLUGIN_DIR}"

    # Link fish conf.d if fish is present
    if [ -d "${HOME}/.config/fish" ]; then
        local fish_conf_dir="${HOME}/.config/fish/conf.d"
        mkdir -p "${fish_conf_dir}"
        if [ -f "${PLUGIN_DIR}/conf.d/dotsecenv.fish" ]; then
            ln -sf "${PLUGIN_DIR}/conf.d/dotsecenv.fish" "${fish_conf_dir}/dotsecenv.fish"
            success "Fish conf.d linked"
        fi
    fi

    # Additionally integrate with detected plugin managers
    # The + form: bash 3.2 (macOS) rejects an empty array under `set -u`.
    local mgr
    for mgr in ${DETECTED_MANAGERS[@]+"${DETECTED_MANAGERS[@]}"}; do
        case "${mgr}" in
            ohmyzsh)
                if [ ! -d "${OMZ_PLUGIN_LINK}" ]; then
                    ln -sf "${PLUGIN_DIR}" "${OMZ_PLUGIN_LINK}"
                fi
                success "Oh My Zsh plugin linked"
                instructions+=("${BOLD}Oh My Zsh:${RESET} Add ${BOLD}dotsecenv${RESET} to plugins=(...) in your .zshrc")
                ;;
            zinit)
                success "Zinit detected"
                instructions+=("${BOLD}Zinit:${RESET} Add to your .zshrc:")
                instructions+=("  zinit light ${GITHUB_ORG}/plugin")
                ;;
            antidote)
                success "Antidote detected"
                instructions+=("${BOLD}Antidote:${RESET} Add to ~/.zsh_plugins.txt:")
                instructions+=("  ${GITHUB_ORG}/plugin")
                ;;
            ohmybash)
                if [ ! -d "${OMB_PLUGIN_LINK}" ]; then
                    ln -sf "${PLUGIN_DIR}" "${OMB_PLUGIN_LINK}"
                fi
                success "Oh My Bash plugin linked"
                instructions+=("${BOLD}Oh My Bash:${RESET} Add ${BOLD}dotsecenv${RESET} to plugins=(...) in your .bashrc")
                ;;
            fisher)
                info "Installing plugin via Fisher..."
                fish -c "fisher install ${GITHUB_ORG}/plugin" 2>/dev/null || warn "Fisher install failed"
                success "Fisher plugin installed"
                ;;
            ohmyfish)
                info "Installing plugin via Oh My Fish..."
                fish -c "omf install ${GITHUB_ORG}/plugin" 2>/dev/null || warn "Oh My Fish install failed"
                success "Oh My Fish plugin installed"
                ;;
        esac
    done

    # Source instructions for shells without a detected manager
    instructions+=("Add to your ${BOLD}.zshrc${RESET}:")
    instructions+=("  source ${PLUGIN_DIR}/dotsecenv.plugin.zsh")
    instructions+=("Add to your ${BOLD}.bashrc${RESET}:")
    instructions+=("  source ${PLUGIN_DIR}/dotsecenv.plugin.bash")

    if [ "${#instructions[@]}" -gt 0 ]; then
        printf "\n"
        info "Plugin setup instructions:"
        for line in "${instructions[@]}"; do
            printf "    %b\n" "$line"
        done
    fi
}

# ---------------------------------------------------------------------------
# Terraform credentials helper
# ---------------------------------------------------------------------------
install_tf_helper() {
    local tmp_dir="$1"

    info "Installing Terraform credentials helper..."
    resolve_component_dirs
    local helper_src="${tmp_dir}/contrib/terraform-credentials-dotsecenv"

    if [ ! -f "${helper_src}" ]; then
        warn "Terraform credentials helper not found in archive; skipping"
        return 0
    fi

    if need_sudo "${TF_PLUGIN_DIR}" 2>/dev/null; then
        maybe_sudo mkdir -p "${TF_PLUGIN_DIR}"
        maybe_sudo install -m 755 "${helper_src}" "${TF_PLUGIN_DIR}/terraform-credentials-dotsecenv"
    else
        mkdir -p "${TF_PLUGIN_DIR}"
        install -m 755 "${helper_src}" "${TF_PLUGIN_DIR}/terraform-credentials-dotsecenv"
    fi
    TF_HELPER_TARGET="${TF_PLUGIN_DIR}"
    success "Terraform credentials helper installed to ${TF_PLUGIN_DIR}"

    printf "\n"
    printf "${BLUE}==>${RESET} Add the following to your ${BOLD}~/.terraformrc${RESET}:\n"
    cat <<'TFEOF'

    credentials_helper "dotsecenv" {}

TFEOF
}

# ---------------------------------------------------------------------------
# Git credential helper
# ---------------------------------------------------------------------------
install_git_credential_helper() {
    local tmp_dir="$1"

    info "Installing git credential helper..."

    local helper_src="${tmp_dir}/contrib/git-credential-dotsecenv"
    if [ ! -f "${helper_src}" ]; then
        warn "Git credential helper not found in archive; skipping"
        return 0
    fi

    # git resolves git-credential-* on PATH; install alongside the binary.
    local dest="${INSTALL_DIR}/git-credential-dotsecenv"
    if need_sudo "${INSTALL_DIR}" 2>/dev/null; then
        maybe_sudo install -m 755 "${helper_src}" "${dest}"
    else
        install -m 755 "${helper_src}" "${dest}"
    fi
    GIT_HELPER_TARGET="${dest}"
    success "Git credential helper installed to ${dest}"

    check_git_version_for_helper

    printf "\n"
    printf "${BLUE}==>${RESET} Enable it with:\n"
    cat <<'GITEOF'

    git config --global --replace-all credential.helper ""
    git config --global --add credential.helper dotsecenv

GITEOF
    printf "  The empty value first clears any helper set by a lower-priority\n"
    printf "  config file, such as the osxkeychain that Apple Git enables.\n"
    printf "  Requires ${BOLD}jq${RESET}. For OAuth without a stored token, also add a\n"
    printf "  generator such as git-credential-oauth (configured last).\n"
}

# The OAuth workflow needs git 2.41, the first release that round-trips
# oauth_refresh_token. Older git drops the field without saying anything, so the
# generator re-runs its browser flow on every fetch and nothing points at why.
# A stored token works on any version, so this is a warning, not a failure.
check_git_version_for_helper() {
    local raw major minor rest
    raw="$(git --version 2>/dev/null | awk '{print $3}')"

    if [ -z "${raw}" ]; then
        warn "git is not on PATH; install git to use the credential helper"
        return 0
    fi

    major="${raw%%.*}"
    rest="${raw#*.}"
    minor="${rest%%.*}"
    case "${major}" in ''|*[!0-9]*) return 0 ;; esac
    case "${minor}" in ''|*[!0-9]*) return 0 ;; esac

    if [ "${major}" -lt 2 ] || { [ "${major}" -eq 2 ] && [ "${minor}" -lt 41 ]; }; then
        warn "git ${raw} predates 2.41, which is where oauth_refresh_token round-trips."
        warn "A stored token works fine. The OAuth workflow will loop back to the browser."
    fi
}

# ---------------------------------------------------------------------------
# Uninstall
# ---------------------------------------------------------------------------
REMOVED=0

remove_path() {
    if need_sudo "$(dirname "$1")"; then
        maybe_sudo rm -rf "$1" || error "Could not remove $1"
    else
        rm -rf "$1" || error "Could not remove $1"
    fi
    success "Removed $1"
    REMOVED=1
}

# deb, rpm and Arch packages of dotsecenv own some of the --system paths on Linux,
# but nothing under HOME or /usr/local.
is_packaged() {
    case "$1" in "${HOME}"/*|/usr/local/*) return 1 ;; esac
    dpkg -S "$1" >/dev/null 2>&1 || rpm -qf "$1" >/dev/null 2>&1 || pacman -Qo "$1" >/dev/null 2>&1
}

# The installer writes regular files. A symlink here is someone else's, such as
# Homebrew's under /usr/local on an Intel Mac.
remove_file() {
    [ -e "$1" ] || [ -L "$1" ] || return 0
    if [ -L "$1" ] || [ ! -f "$1" ] || is_packaged "$1"; then
        warn "Kept $1: it is a symlink or belongs to a system package"
        return 0
    fi
    remove_path "$1"
}

# remove_link LINK TARGET: remove LINK only if it points at TARGET.
remove_link() {
    [ "$(readlink "$1" 2>/dev/null)" = "$2" ] || return 0
    remove_path "$1"
}

# True when DIR is a git clone with no changed, added or ignored files, local
# commits or stashes, so that deleting it loses nothing.
is_pristine_clone() {
    local dir="$1" local_work
    [ ! -L "${dir}" ] && [ -e "${dir}/.git" ] || return 1
    # Git refuses to read a clone that root owns unless safe.directory allows it.
    local git_clone=(git -c safe.directory='*' -C "${dir}")
    local_work="$("${git_clone[@]}" status --porcelain --ignored \
        && "${git_clone[@]}" log --oneline HEAD --branches --not --remotes \
        && "${git_clone[@]}" stash list)" || return 1
    [ -z "${local_work}" ]
}

uninstall_shell_plugin() {
    remove_link "${HOME}/.config/fish/conf.d/dotsecenv.fish" "${PLUGIN_DIR}/conf.d/dotsecenv.fish"
    remove_link "${OMZ_PLUGIN_LINK}" "${PLUGIN_DIR}"
    remove_link "${OMB_PLUGIN_LINK}" "${PLUGIN_DIR}"

    [ -d "${PLUGIN_DIR}" ] || return 0
    if ! is_pristine_clone "${PLUGIN_DIR}"; then
        warn "Kept ${PLUGIN_DIR}: it is not an unmodified clone made by this installer"
        return 0
    fi
    remove_path "${PLUGIN_DIR}"
    # The default vault lives in the parent directory: remove that only if empty.
    local parent
    parent="$(dirname "${PLUGIN_DIR}")"
    if [ -z "$(ls -A "${parent}")" ]; then remove_path "${parent}"; fi
}

# Name the settings that break without the removed files. The installer only
# printed them, so the user added them and the user removes them.
warn_dangling_settings() {
    local file
    if [ ! -d "${PLUGIN_DIR}" ]; then
        for file in "${ZDOTDIR:-${HOME}}/.zshrc" "${HOME}/.bashrc" "${HOME}/.bash_profile"; do
            if grep -qsF "${PLUGIN_DIR}/" "${file}"; then
                warn "${file} still sources the plugin from ${PLUGIN_DIR}; remove that line"
            fi
        done
    fi
    if grep -qsF "${GITHUB_ORG}/plugin" "${HOME}/.config/fish/fish_plugins" "${HOME}/.config/omf/bundle"; then
        warn "Fisher or Oh My Fish still manages ${GITHUB_ORG}/plugin; remove it there if you no longer want it"
    fi
    if ! command -v git-credential-dotsecenv >/dev/null 2>&1 \
        && [ -n "$(git config --global --get-all credential.helper '^dotsecenv$' 2>/dev/null)" ]; then
        warn "git still uses the removed credential helper; run: git config --global --unset-all credential.helper '^dotsecenv\$'"
    fi
    if [ ! -e "${TF_PLUGIN_DIR}/terraform-credentials-dotsecenv" ] \
        && grep -qsF 'credentials_helper "dotsecenv"' "${HOME}/.terraformrc"; then
        warn "${HOME}/.terraformrc still names the dotsecenv credentials helper; remove that block if no other copy is installed"
    fi
}

# Remove what an install with the same --system and --install-dir wrote. A
# component turned off with --no-install-* stays.
uninstall() {
    resolve_install_dir
    resolve_component_dirs

    if [ "${INSTALL_SHELL_PLUGIN}" = "1" ]; then
        uninstall_shell_plugin
    fi
    if [ "${INSTALL_COMPLETIONS}" = "1" ]; then
        remove_file "${BASH_COMP_DIR}/dotsecenv"
        remove_file "${ZSH_COMP_DIR}/_dotsecenv"
        remove_file "${FISH_COMP_DIR}/dotsecenv.fish"
    fi
    if [ "${INSTALL_MAN_PAGES}" = "1" ]; then
        local man_file
        for man_file in "${MAN_DIR}"/dotsecenv.1 "${MAN_DIR}"/dotsecenv-*.1; do
            remove_file "${man_file}"
        done
    fi
    if [ "${INSTALL_TF_CREDENTIALS_HELPER}" = "1" ]; then
        remove_file "${TF_PLUGIN_DIR}/terraform-credentials-dotsecenv"
    fi
    if [ "${INSTALL_GIT_CREDENTIALS_HELPER}" = "1" ]; then
        remove_file "${INSTALL_DIR}/git-credential-dotsecenv"
    fi
    remove_file "${INSTALL_DIR}/dotsecenv"

    warn_dangling_settings

    if [ "${REMOVED}" -eq 1 ]; then
        success "dotsecenv uninstalled. Your vaults and config are unchanged"
    elif is_system_install; then
        info "Nothing to remove: found no system-wide install"
    else
        info "Nothing to remove: found no install in your home directory. For a system-wide one, add --system"
    fi
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
print_summary() {
    local comp_dir man_dir
    if is_system_install; then
        comp_dir="${SHARE_PREFIX}"
        man_dir="/usr/local/share/man/man1"
    else
        comp_dir="${HOME}/.local/share"
        man_dir="${HOME}/.local/share/man/man1"
    fi

    printf "\n"
    printf "${GREEN}${BOLD}dotsecenv ${VERSION} installation complete!${RESET}\n"
    printf "\n"
    printf "  Binary:       ${INSTALL_DIR}/dotsecenv\n"
    [ "${INSTALL_COMPLETIONS}" = "1" ] && printf "  Completions:  ${comp_dir}/\n"
    [ "${INSTALL_MAN_PAGES}" = "1" ] && printf "  Man pages:    ${man_dir}/\n"
    if [ "${INSTALL_SHELL_PLUGIN}" = "1" ]; then
        local plugin_summary_dir
        if is_system_install; then
            plugin_summary_dir="${SHARE_PREFIX}/dotsecenv/plugin"
        else
            plugin_summary_dir="${HOME}/.local/share/dotsecenv/plugin"
        fi
        printf "  Shell plugin: ${plugin_summary_dir}/\n"
    fi
    # Both helpers skip themselves when the archive does not carry them, which is
    # what happens on a release older than the one that added them. Report the
    # path only once something is there to report.
    [ -n "${TF_HELPER_TARGET}" ] && printf "  TF helper:    ${TF_HELPER_TARGET}/\n"
    [ -n "${GIT_HELPER_TARGET}" ] && printf "  Git helper:   ${GIT_HELPER_TARGET}\n"
    printf "\n"
    printf "  Get started:  ${BOLD}dotsecenv --help${RESET}\n"
    printf "\n"
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --version)
                VERSION="$2"; shift 2 ;;
            --version=*)
                VERSION="${1#*=}"; shift ;;
            --install-dir)
                INSTALL_DIR="$2"; shift 2 ;;
            --install-dir=*)
                INSTALL_DIR="${1#*=}"; shift ;;
            --install-shell-plugin)
                INSTALL_SHELL_PLUGIN=1; shift ;;
            --no-install-shell-plugin)
                INSTALL_SHELL_PLUGIN=0; shift ;;
            --install-tf-credentials-helper)
                INSTALL_TF_CREDENTIALS_HELPER=1; shift ;;
            --no-install-tf-credentials-helper)
                INSTALL_TF_CREDENTIALS_HELPER=0; shift ;;
            --install-git-credentials-helper)
                INSTALL_GIT_CREDENTIALS_HELPER=1; shift ;;
            --no-install-git-credentials-helper)
                INSTALL_GIT_CREDENTIALS_HELPER=0; shift ;;
            --install-completions)
                INSTALL_COMPLETIONS=1; shift ;;
            --no-install-completions)
                INSTALL_COMPLETIONS=0; shift ;;
            --install-man-pages)
                INSTALL_MAN_PAGES=1; shift ;;
            --no-install-man-pages)
                INSTALL_MAN_PAGES=0; shift ;;
            --system)
                SYSTEM_INSTALL=1; shift ;;
            --verify)
                VERIFY=1; shift ;;
            --no-verify)
                VERIFY=0; shift ;;
            --uninstall)
                UNINSTALL=1; shift ;;
            -h|--help)
                cat <<USAGE
dotsecenv installer

Usage:
  curl -fsSL https://get.dotsecenv.com/install.sh | bash
  curl -fsSL https://get.dotsecenv.com/install.sh | bash -s -- [OPTIONS]

Options:
  --version VERSION                  Install specific version (default: latest)
  --install-dir DIR                  Install binary to DIR (default: ~/.local/bin)
  --[no-]install-shell-plugin        Install shell plugin (default: yes)
  --[no-]install-tf-credentials-helper  Install Terraform helper (default: yes)
  --[no-]install-git-credentials-helper Install git credential helper (default: yes)
  --[no-]install-completions         Install shell completions (default: yes)
  --[no-]install-man-pages           Install man pages (default: yes)
  --system                           Install system-wide (/usr/local/bin, shared
                                     completions/man pages) instead of user home
  --[no-]verify                      Verify the GPG signature and checksum, and
                                     stop on any failure (default: yes)
  --uninstall                        Remove what the installer wrote. Pass the same
                                     --system or --install-dir as for the install.
                                     Vaults and config stay
  -h, --help                         Show this help

Environment variables:
  VERSION, INSTALL_DIR, INSTALL_SHELL_PLUGIN, INSTALL_TF_CREDENTIALS_HELPER,
  INSTALL_GIT_CREDENTIALS_HELPER, INSTALL_COMPLETIONS, INSTALL_MAN_PAGES,
  SYSTEM_INSTALL, VERIFY
USAGE
                exit 0
                ;;
            *)
                error "Unknown option: $1 (use --help for usage)"
                ;;
        esac
    done
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
    parse_args "$@"

    printf "${BOLD}dotsecenv installer${RESET}\n\n"

    if [ "${UNINSTALL}" -eq 1 ]; then
        uninstall
        return
    fi

    detect_os
    detect_arch
    detect_downloader
    resolve_version
    check_retracted
    resolve_install_dir

    TMPDIR_ROOT="$(mktemp -d)"
    local tmp_dir="${TMPDIR_ROOT}"

    install_binary "${tmp_dir}"

    if [ "${INSTALL_COMPLETIONS}" = "1" ]; then
        install_completions "${tmp_dir}"
    fi

    if [ "${INSTALL_MAN_PAGES}" = "1" ]; then
        install_man_pages "${tmp_dir}"
    fi

    if [ "${INSTALL_SHELL_PLUGIN}" = "1" ]; then
        install_shell_plugin
    fi

    if [ "${INSTALL_TF_CREDENTIALS_HELPER}" = "1" ]; then
        install_tf_helper "${tmp_dir}"
    fi

    if [ "${INSTALL_GIT_CREDENTIALS_HELPER}" = "1" ]; then
        install_git_credential_helper "${tmp_dir}"
    fi

    print_summary
}

if [[ -z "${BASH_SOURCE[0]:-}" ]] || [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi

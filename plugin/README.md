# dotsecenv/plugin

> **⚠️ Source has moved.** The shell plugin source of truth lives in [`dotsecenv/dotsecenv`](https://github.com/dotsecenv/dotsecenv) at [`plugin/`](https://github.com/dotsecenv/dotsecenv/tree/main/plugin). Open issues and pull requests against `dotsecenv/dotsecenv`. Releases publish here so plugin managers (oh-my-zsh, fisher, etc.) keep working.

Shell plugins for [dotsecenv](https://github.com/dotsecenv/dotsecenv) that automatically load `.env` and `.secenv` files when entering directories.

## Features

- Automatically loads `.env` and `.secenv` files when you `cd` into a directory
- Restores the previous values of its variables when you leave the directory
- Fetches secrets from your dotsecenv vault using the `{dotsecenv}` or `{dotsecenv/KEY}` syntax
- Security checks: refuses to load world-writable files or files not owned by you (or root)
- Trust system: prompts before loading `.secenv` files from untrusted directories
- `dotsecenv secret reload` and `dotsecenv secret cp`, plus `dse` as an alias for `dotsecenv`

## Installation

### Quick Install (All Shells)

```bash
curl -fsSL https://raw.githubusercontent.com/dotsecenv/plugin/main/install.sh | bash
```

The installer copies the plugin to `~/.local/share/dotsecenv/plugin` and adds a `source` line to each shell's RC file. Releases before 0.13.0 installed into `~/.local/share/dotsecenv`. The installer refuses such an install and changes nothing; upgrade it by hand with `.releasetools/mind-the-diff/0.13.0.md`.

### Plugin Managers

#### Zsh - Oh My Zsh

```bash
git clone https://github.com/dotsecenv/plugin ${ZSH_CUSTOM:-~/.oh-my-zsh/custom}/plugins/dotsecenv

# Add to plugins in ~/.zshrc
plugins=(... dotsecenv)
```

#### Zsh - Zinit

```zsh
zinit light dotsecenv/plugin
```

#### Zsh - Antidote

Add to `~/.zsh_plugins`:

```
dotsecenv/plugin
```

#### Bash - Oh My Bash

```bash
git clone https://github.com/dotsecenv/plugin ~/.oh-my-bash/custom/plugins/dotsecenv

# Add to plugins in ~/.bashrc
plugins=(... dotsecenv)
```

#### Fish - Fisher

```fish
fisher install dotsecenv/plugin
```

#### Fish - Oh My Fish

```fish
omf install https://github.com/dotsecenv/plugin
```

### Manual Installation

#### Zsh

Add to your `~/.zshrc`:

```zsh
source /path/to/dotsecenv/plugin/dotsecenv.plugin.zsh
```

#### Bash

Add to your `~/.bashrc` or `~/.bash_profile`:

```bash
source /path/to/dotsecenv/plugin/dotsecenv.plugin.bash
```

#### Fish

Add to your `~/.config/fish/config.fish`:

```fish
source /path/to/dotsecenv/plugin/conf.d/dotsecenv.fish
```

## File Syntax

### Plain environment variables (`.env`)

```bash
DATABASE_HOST=localhost
DATABASE_PORT=5432
API_KEY=my-api-key
```

### Secret references (`.secenv`)

```bash
# Fetch secret named "DATABASE_PASSWORD" and export as DATABASE_PASSWORD
DATABASE_PASSWORD={dotsecenv}

# Fetch secret named "PROD_API_KEY" and export as API_KEY
API_KEY={dotsecenv/PROD_API_KEY}

# Namespaced secrets (double colon separates namespace)
DB_PASS={dotsecenv/prod::DB_PASSWORD}

# Plain values work here too
DEBUG=true
```

### Syntax Reference

| Pattern | Behavior |
| ------- | -------- |
| `{dotsecenv}` | Fetches secret with same name as the variable |
| `{dotsecenv/SECRET_NAME}` | Fetches secret with the specified name |
| `{dotsecenv/ns::SECRET}` | Fetches namespaced secret (`::` separates namespace) |
| `{dotsecenv/}` | Treated as plain value (literal string) |
| `{dotsecenv/a/b}` | Error: only one `/` allowed, line skipped |
| `{dotsecenv/invalid-name}` | Error: invalid characters, line skipped |

Secret names must start with a letter or underscore, followed by letters, numbers, or underscores. Namespaced secrets use `::` as separator (e.g., `namespace::SECRET_NAME`).

### Two-Phase Loading

1. **Phase 1**: All plain `KEY=value` entries are loaded first
2. **Phase 2**: All `{dotsecenv}` references are resolved via the CLI

If both `.env` and `.secenv` define the same variable, `.secenv` takes precedence (with a warning).

## Commands

The plugin wraps `dotsecenv` in a shell function. It runs these two commands itself and passes everything else to the binary.

| Command                    | Description                                                                          |
| -------------------------- | ------------------------------------------------------------------------------------ |
| `dotsecenv secret reload`  | Unload everything, then load each `.secenv` from the git root (or `/`) down to `$PWD` |
| `dotsecenv secret cp NAME` | Copy a secret to the clipboard                                                       |
| `dse ...`                  | Alias for `dotsecenv ...`                                                            |

`dse reload`, `dse sync`, `dse up`, `dse get`, `dse cp` and `reloadsecenv` were removed. Use `dotsecenv secret reload`, `dotsecenv secret cp NAME` and `dse secret get NAME`.

### Clipboard Support

`dotsecenv secret cp` uses:

- **macOS**: `pbcopy`
- **Linux (X11)**: `xclip` or `xsel`
- **Linux (Wayland)**: `wl-copy`

## Trust System

When you first enter a directory containing a `.secenv` file, the plugin prints the file and asks:

```shell
dotsecenv: found .secenv in /path/to/project
  DATABASE_PASSWORD={dotsecenv}
Load secrets? [y]es / [n]o / [a]lways:
```

| Response       | Behavior                                   |
| -------------- | ------------------------------------------ |
| `y` / `yes`    | Load secrets for this shell session only   |
| `n` / `no`     | Skip loading, don't ask again this session |
| `a` / `always` | Trust this file permanently                |

Trust covers the file's contents. The plugin stores a SHA-256 of the `.secenv` with the directory (one `<sha256> <directory>` line per directory in `~/.config/dotsecenv/trusted_dirs`), and asks again when the file changes, including a change back to older contents. Without `sha256sum` or `shasum` it asks on every visit.

## Security

The plugins perform security checks before loading files:

1. **Ownership**: Files must be owned by the current user or root
2. **Permissions**: Files must not be world-writable

If a file fails these checks, the plugin refuses to source it and prints one of:

```shell
dotsecenv: refusing to load /path/.secenv - world-writable
dotsecenv: refusing to load /path/.secenv - not owned by current user or root
```

`chmod go-w .secenv` is enough to satisfy the permissions check; `chmod 600` works too. The ownership check accepts files owned by either the current user (`id -u`) or root (UID 0).

## Configuration

| Variable                      | Default                            | Description              |
| ----------------------------- | ---------------------------------- | ------------------------ |
| `DOTSECENV_TRUSTED_DIRS_FILE` | `~/.config/dotsecenv/trusted_dirs` | Trusted directories list |

The default follows `XDG_CONFIG_HOME` when it is set. The dotsecenv config file is separate: the CLI reads its path from `-c` or `DOTSECENV_CONFIG`.

## Requirements

- [dotsecenv](https://github.com/dotsecenv/dotsecenv) CLI installed and in PATH
- bash 5.0+, zsh 5.0+, or fish 3.0+

## Uninstalling

```shell
curl -fsSL https://raw.githubusercontent.com/dotsecenv/plugin/main/install.sh | bash -s -- --uninstall
```

Uninstall removes only the files the plugin installed and the `source` lines the installer added. Your vault, anything else in `~/.local/share/dotsecenv`, and your own RC lines that mention dotsecenv stay.

Or manually remove the source line from your shell's RC file.

## License

Apache-2.0

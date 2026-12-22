# Unreleased

## dotsecenv-policy-behavior-floor-60

A policy fragment's `behavior.restrict_to_configured_vaults` now sets a floor. A user config `true` against a policy
`false` stays `true`, with no warning. Before, the policy turned it off and printed `warning: policy overrides user
behavior.restrict_to_configured_vaults: user value true replaced by false from <path>`. Every other pair of values
keeps its result.

`restrict_to_configured_vaults: true` makes `-v PATH` for a vault outside the config's list exit 1 with
`restrict_to_configured_vaults: ignoring vaults in configuration and using specified vault arguments is not allowed`.
With `false` or no value it warns `warning: ignoring vaults in configuration and using specified vault arguments` and
runs.

### Where

CONFIG, the user config, by default `~/.config/dotsecenv/config`. `/etc/dotsecenv/policy.d/*.yaml`, which every user
of the machine reads and an admin usually owns.

### Detect

```shell
k=restrict_to_configured_vaults
u=$(grep -E "^[[:space:]]+$k:" CONFIG | tail -n 1 | awk '{print $2}')
p=$(cat /etc/dotsecenv/policy.d/*.yaml 2>/dev/null | grep -E "^[[:space:]]+$k:" | tail -n 1 | awk '{print $2}')
[ "$u" = true ] && [ "$p" = false ] && echo "$k: config true, policy false"
```

A hit means that the config sets the key `true` and the last fragment sets it `false`. It misses a value written in
quotes.

### Ask first

Keep the stricter `true`, or set `false` in the config to keep the result of release 0.14.0. A key kept at `true`
stays reported.

### Change

To keep the result of release 0.14.0:

```shell
sed -E 's/^([[:space:]]+restrict_to_configured_vaults:)[[:space:]]*true/\1 false/' CONFIG > CONFIG.new &&
  cat CONFIG.new > CONFIG && rm CONFIG.new
```

### Verify

The check from Detect prints nothing, and `dotsecenv policy list` shows the value the person chose.

## dotsecenv-approved-algorithms-curveless-entry-61

An `approved_algorithms` entry for `ECC`, `EdDSA` or `ML-KEM` with no `curves` allows no curve, also when a policy
lists the same family. A policy fragment with such an entry is refused with `empty allow-list field: <path> lists
<ALGO> in approved_algorithms with no curves, which allows no curve (list the curves to allow)`, exit 1, and every
command that loads the config stops. Before, a side with no curves let the other side's curves through. A user entry
with no curves against a policy that lists curves drops the family with `policy and your approved_algorithms have no
common curves for <ALGO>; this algorithm is now unusable`.

### Where

`/etc/dotsecenv/policy.d/*.yaml`, a system file that every user of the machine reads. CONFIG, the user config.

### Detect

```shell
awk '
function flush() { if (fam != "" && !cur) print src ": " fam " has no curves"; fam = ""; cur = 0 }
FNR == 1 { flush() }
/^[[:space:]]*-[[:space:]]+algo:/ { flush(); v = $0; sub(/.*algo:[[:space:]]*/, "", v); sub(/[[:space:]]*#.*/, "", v); gsub(/["[:space:]]/, "", v)
  if (v == "ECC" || v == "EdDSA" || v == "ML-KEM") { fam = v; src = FILENAME ":" FNR }; next }
/^[[:space:]]*curves:[[:space:]]*\[[[:space:]]*\]/ { next }
/^[[:space:]]*curves:/ { cur = 1; next }
/^[^[:space:]#-]/ { flush() }
END { flush() }' /etc/dotsecenv/policy.d/*.yaml CONFIG
```

A hit names the file and line of an entry with no curves. It misses an entry written on one line with braces, or with
`curves` above `algo`. With this release, `dotsecenv policy validate` also exits 1 on a refused fragment.

### Ask first

- Which curves to allow. To keep the result of release 0.14.0, list for a policy entry the curves the users' configs
  allowed, and for a user entry the curves the policy lists. Deleting the entry refuses the family.
- A fragment reaches every user on the machine. A fragment that lists its curves also loads on release 0.14.0.

### Change

Add the chosen curves under the entry, for example:

```yaml
- algo: ECC
  curves:
    - P-384
  min_bits: 384
```

### Verify

The check from Detect prints nothing, and `dotsecenv policy validate` exits 0.

## dotsecenv-approved-algorithms-encryption-subkey-62

`approved_algorithms` now also checks each encryption subkey that can still be used, where it checked only the
primary key. `identity add`, and `secret store` or `secret share` that add an identity to a vault, exit 9 with
`algorithm not allowed: encryption subkey <algo> (<bits> bits)`. `dotsecenv validate` prints
` ✗ (encryption subkey <algo> not allowed by requirements)` and exits 9 for an identity already in the vault. For
example, an Ed25519 key with an RSA subkey fails without an `RSA` entry. Keys made by `identity create` still pass.

| Subkey                          | Checked as                      | Passes when                                     |
| ------------------------------- | ------------------------------- | ----------------------------------------------- |
| ECDH cv25519, or X25519         | `EdDSA` `Ed25519`, 256 bits     | `EdDSA` lists `Ed25519`, `min_bits` at most 256 |
| X448                            | `EdDSA` `Ed448`, 448 bits       | `EdDSA` lists `Ed448`                           |
| ECDH P-256, P-384, P-521        | `ECC` with that curve and size  | `ECC` lists the curve and `min_bits` fits       |
| RSA                             | `RSA` with its size             | an `RSA` entry with `min_bits` at most the size |
| ML-KEM-768+X25519               | that name, 768 bits             | `ML-KEM` lists `ML-KEM-768+X25519`              |
| ECDH on another curve, Elgamal  | `ECDH`, `Elgamal`               | only an entry with that `algo`                  |

### Where

CONFIG, the user config; `/etc/dotsecenv/policy.d/*.yaml`, which narrows it for every user of the machine. Committed
vaults: a CI job that runs `validate` on a shared vault fails for the whole team once one stored identity fails.

### Detect

This reads FINGERPRINT from the local keyring and changes nothing. It uses the colon listing's fields 2 (validity),
3 (bits), 4 (algorithm), 12 (capabilities) and 17 (curve):

```bash
gpg --with-colons --list-keys FINGERPRINT |
  awk -F: '$1 == "sub" && $12 ~ /e/ && $2 !~ /[rei]/ { c = $17
    if ($4 == 1) print "RSA"; else if (c == "cv25519" || $4 == 25) print "Ed25519"
    else if (c == "cv448" || c == "x448" || $4 == 26) print "Ed448"
    else if (c ~ /^nistp/) { sub(/^nistp/, "P-", c); print c } else print "other:" $4 ":" c }' |
  while read -r need; do
    case "$need" in
      RSA) grep -qE 'algo:[[:space:]]*RSA' CONFIG ;;
      other:*) false ;;
      *) grep -qE "^[[:space:]]*-[[:space:]]*$need[[:space:]]*\$" CONFIG ;;
    esac || echo "encryption subkey $need: not in CONFIG"
  done
```

A hit names a subkey that CONFIG does not approve. Run the check with `sh` or `bash`; zsh rejects it. It does not
compare `min_bits`, and reports every ML-KEM subkey as `other`, also after the change. With this release, `dotsecenv validate` checks the identities stored in a vault.

### Ask first

Widen `approved_algorithms` to the subkey, or replace the key. A policy fragment is shared, and needs its admin.

### Change

To widen, add the subkey's curve under its family in CONFIG, and in the policy when it lists the family, for example:

```yaml
- algo: EdDSA
  curves:
    - Ed25519
  min_bits: 256
```

### Verify

The check from Detect prints nothing, and `dotsecenv validate` exits 0.

## dotsecenv-vault-format-1-refused-63

Every command refuses a vault in format 1 and exits 3 with `vault format 1 is not read by this release; upgrade it
with .releasetools/mind-the-diff/0.15.0.md`. No command converts one: a write no longer rewrites it, and `doctor --fix`
only defragments. Up to release 0.14.0 a format 1 vault was read, a write converted it to format 2, and
`doctor --fix` converted it on request. Where the config lists a second vault that loads, other commands run without
the format 1 vault and without a message; `dotsecenv doctor` and `dotsecenv validate` report it and exit 3.

### Where

Every vault file: the paths under `vault:` in the config, paths passed with `-v`, and the defaults
`.dotsecenv/vault`, `~/.local/share/dotsecenv/vault` and `/var/lib/dotsecenv/vault`. A committed vault and
`/var/lib/dotsecenv/vault` are read by other people and by CI.

### Detect

```shell
awk 'NR == 1 && $0 == "# === VAULT HEADER v1 ===" { print FILENAME ": format 1"; exit }
     NR == 2 { if ($0 ~ /^\{"version":1,/) print FILENAME ": format 1"; exit }' VAULT
```

`VAULT` is the path of a vault file. A hit is a vault in format 1, with the old marker on line 1 or `"version":1` on
line 2.

### Ask first

- Every reader of the vault needs release 0.4.0 or later. Release 0.3.3 and older refuse format 2, and no command
  converts a vault back.
- The conversion needs release 0.14.0 on the machine for one command. How to get it is the person's choice: the
  release page, or `scripts/install.sh --version v0.14.0` into a separate directory.
- A committed vault changes for every teammate and CI job. Convert it once and commit the result.

### Change

Release 0.14.0 is the one release to use. With `DOTSECENV_0_14` as the path of its binary and CONFIG as a config that
lists the vault:

```shell
cp VAULT VAULT.format1
"$DOTSECENV_0_14" -c CONFIG doctor --fix
```

Release 0.14.0 reads a config written for this release. Delete `VAULT.format1` once Verify passes.

### Verify

The awk from Detect prints nothing, line 1 is `# === VAULT HEADER ===`, line 2 starts with `{"version":2,`, and
`dotsecenv -c CONFIG validate` with the new release exits 0.

## dotsecenv-config-upgrade-key-removed-64

The key `behavior.require_explicit_vault_upgrade` is removed. A config or a policy fragment that sets it to `true`
stops every command, exit 2, with `behavior.require_explicit_vault_upgrade was removed and cannot be true; delete the
line, and see .releasetools/mind-the-diff/0.15.0.md`. A line set to `false` is ignored. `init config` wrote
`require_explicit_vault_upgrade: false` into every config from release 0.0.9 to 0.14.0, so most configs hold the line.
`policy list` no longer shows the key.

### Where

CONFIG, the user config, by default `~/.config/dotsecenv/config`, on each machine and in CI images.
`/etc/dotsecenv/policy.d/*.yaml`, which every user of the machine reads and an admin usually owns.

### Detect

```shell
grep -nE '^[[:space:]]+require_explicit_vault_upgrade:' CONFIG /etc/dotsecenv/policy.d/*.yaml 2>/dev/null
```

A hit is a line that sets the key, with its file and line number. A line that ends in `true` is refused. A line that
ends in `false` does nothing and is safe to delete.

### Ask first

- A policy fragment belongs to the machine's admin, and release 0.14.0 on the same machine still reads the key.
- A line set to `true` protected a format 1 vault. Convert that vault first, as
  `dotsecenv-vault-format-1-refused-63` says.

### Change

Delete the line from each file with a hit:

```shell
sed -E '/^[[:space:]]+require_explicit_vault_upgrade:/d' FILE > FILE.new && cat FILE.new > FILE && rm FILE.new
```

### Verify

The grep from Detect prints nothing, and `dotsecenv policy validate` exits 0.

## dotsecenv-secret-put-renamed-65

`dotsecenv secret put` no longer stores a secret. Before, `put` was another name for `secret store`. Now it reads
nothing from stdin, changes no vault, prints the following to stderr and exits 1:

```text
'secret put' was renamed to 'secret store' in release 0.4.6 and is no longer accepted.
Upgrade its callers with .releasetools/mind-the-diff/0.15.0.md.
```

`dotsecenv secret store` takes the same arguments and flags.

### Where

Scripts, Makefiles, CI workflow files and shell aliases that call `dotsecenv secret put`.

### Detect

```shell
grep -rnE 'dotsecenv[^|;&]*secret[[:space:]]+put([[:space:]]|$)' PATHS
```

A hit is a line that calls `secret put`. It misses a call through a wrapper function or another name for the binary,
such as `dse secret put`.

### Change

Write `store` where `put` was. For one file:

```shell
sed -i.bak -E 's/(dotsecenv[^|;&]*secret[[:space:]]+)put([[:space:]]|$)/\1store\2/' FILE && rm FILE.bak
```

### Verify

The search from Detect prints nothing.

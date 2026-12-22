# Unreleased

## dotsecenv-policy-behavior-floor-60

A policy fragment's `behavior.require_explicit_vault_upgrade` and `behavior.restrict_to_configured_vaults` now set a
floor. A user config `true` against a policy `false` stays `true`, with no warning. Before, the policy turned it off
and printed `warning: policy overrides user behavior.<key>: user value true replaced by false from <path>`. Every other
pair of values keeps its result.

From this release on, `require_explicit_vault_upgrade: true` stops a write from upgrading an outdated vault, and
`false` or no value lets it. `restrict_to_configured_vaults: true` makes `-v PATH` for a vault outside the config's
list exit 1 with `restrict_to_configured_vaults: ignoring vaults in configuration and using specified vault arguments
is not allowed`. With `false` or no value it warns `warning: ignoring vaults in configuration and using specified vault
arguments` and runs.

### Where

CONFIG, the user config, by default `~/.config/dotsecenv/config`. `/etc/dotsecenv/policy.d/*.yaml`, which every user
of the machine reads and an admin usually owns.

### Detect

```shell
for k in require_explicit_vault_upgrade restrict_to_configured_vaults; do
  u=$(grep -E "^[[:space:]]+$k:" CONFIG | tail -n 1 | awk '{print $2}')
  p=$(cat /etc/dotsecenv/policy.d/*.yaml 2>/dev/null | grep -E "^[[:space:]]+$k:" | tail -n 1 | awk '{print $2}')
  [ "$u" = true ] && [ "$p" = false ] && echo "$k: config true, policy false"
done
```

A hit names a key that the config sets `true` and the last fragment sets `false`. It misses a value written in quotes.

### Ask first

Per key, keep the stricter `true`, or set `false` in the config to keep the result of release 0.14.0. A key kept at
`true` stays reported.

### Change

To keep the result of release 0.14.0, with KEY as the reported key:

```shell
sed -E 's/^([[:space:]]+KEY:)[[:space:]]*true/\1 false/' CONFIG > CONFIG.new && cat CONFIG.new > CONFIG && rm CONFIG.new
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

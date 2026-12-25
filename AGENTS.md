# AGENTS.md

Onboarding guide for AI coding agents (Claude Code, Cursor, Aider, OpenAI Codex,
etc.) working on this repository. Human contributors should start with
[README.md](./README.md) and [CONTRIBUTING.md](./CONTRIBUTING.md) instead — this
file is the single canonical entrypoint for agents.

## Overview

`dotsecenv` is a Go CLI for managing GPG-encrypted environment secrets. Vaults
are append-only, signed JSONL files; encryption follows
[RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) OpenPGP with mandatory
AEAD (AES-256-GCM), and signatures meet
[FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final). Release binaries are
pure-Go (no CGO) and built against Go 1.26's native FIPS 140-3 module
(`GOFIPS140=v1.26.0`), with [SLSA Build Level 3](https://slsa.dev/) provenance
attestations.

This repo also ships Claude Code and Codex plugin manifests (`.claude-plugin/`,
`.codex-plugin/`), a GitHub Action
(`action.yml`), a Terraform credentials helper (`contrib/`), and a hermetic
end-to-end test harness verified by network-namespace + strace in CI.

## Repository layout

| Path                | Purpose                                                                        |
| ------------------- | ------------------------------------------------------------------------------ |
| `cmd/dotsecenv/`    | CLI entrypoint (Cobra). One file per command (`cmd_init.go`, `cmd_secret.go`). |
| `internal/cli/`     | CLI command implementations, validators, interactive helpers, error mapping.   |
| `internal/xdg/`     | XDG Base Directory resolution.                                                 |
| `pkg/dotsecenv/`    | Public packages: `config/`, `crypto/`, `gpg/`, `identity/`, `output/`, `policy/`, `vault/`. |
| `contrib/`          | Bash helpers that plug dotsecenv into other tools: `terraform-credentials-dotsecenv` for Terraform/OpenTofu, `git-credential-dotsecenv` for git over HTTPS. |
| `demos/`            | `demo.sh` for asciinema recording (driven by `make demo`).                     |
| `skills/`           | Shared Claude Code and Codex plugin skills (`secenv/`, `secrets/`, `vault/`).     |
| `.agents/skills/`   | Maintainer-only skills, NOT shipped to plugin installers (`changelog/`, `cli-reference-drift/`). |
| `.claude/skills`    | A symlink to `.agents/skills`, so Claude Code loads the same files Codex reads. |
| `.claude-plugin/`   | Claude Code plugin manifest (`plugin.json`, `marketplace.json`).               |
| `.codex-plugin/`    | Codex plugin manifest (`plugin.json`); loads the shared root `skills/` tree.    |
| `.releasetools/mind-the-diff/` | Upgrade files, one per release that broke something (`<version>.md`, and `unreleased.md` until the next release). Each entry names the files a break touches and what to do to each. The `mind-the-diff` agent plugin reads them. |
| `scripts/`          | Install/e2e/release helpers plus agent-plugin version and validation scripts.   |
| `.github/workflows/` | CI + release: `ci.yml` (Go DAG), `ci-agent-plugins.yml`, `ci-plugin.yml`, `ci-website.yml`, `ci-release.yml` (goreleaser snapshot), `e2e-hermetic.yml`, `e2e-install.yml`, `e2e-action-post-release.yml` (reusable, post-release action smoke), `lint-workflows.yml` (actionlint), `mind-the-diff-guard.yml` (a breaking pull request adds an upgrade entry), `release.yml`, `deploy-website.yml`. |
| `vendor/`           | Vendored Go dependencies (used by `make build` for hermetic builds).           |
| `action.yml`        | Composite GitHub Action for installing dotsecenv in CI.                        |
| `.goreleaser.yaml`  | Release pipeline (signs, attests, packages deb/rpm/archlinux).                 |
| `lefthook.yml`      | Git hook config: `pre-commit` runs `make lint`, `pre-push` runs `make clean test build e2e`. |
| `mise.toml`         | Toolchain for working in this repo: go, node, pnpm. `mise install` at the root sets them up. |
| `.mise.toml`        | Declares `dotsecenv` itself as a [mise](https://mise.jdx.dev) tool, for downstream consumers of this repo. |
| `.mise.local.toml`  | Committed override that turns the above off, so working in the repo does not install a released `dotsecenv` over your build. |

## Build / test / lint / e2e

All commands run from the repo root. The Makefile is the source of truth.

### One-time setup

```bash
make install-tools   # installs lefthook, golangci-lint v2.11.4, syft, goreleaser
make hooks           # installs lefthook git hooks
```

### Day-to-day

| Goal                          | Command                                                        |
| ----------------------------- | -------------------------------------------------------------- |
| Build the binary              | `make build` — produces `bin/dotsecenv`. Sets `CGO_ENABLED=0 GOFIPS140=v1.26.0`, builds with `-mod=vendor`. |
| Build + symlink to `~/.local/bin` | `make build-link`                                              |
| Format Go code                | `make fmt`                                                     |
| Lint (vet, fmt check, golangci-lint, `go mod tidy`) | `make lint`                                                    |
| Known vulnerabilities         | `make vulncheck` — runs `govulncheck ./...`; needs network access to `vuln.go.dev`. |
| Unit + integration tests      | `make test` — `go test -v -p 1 ./...`                          |
| Tests with race detector      | `make test-race`                                               |
| End-to-end tests (CLI)        | `make build e2e` — `bin/dotsecenv` must exist; runs `scripts/e2e.sh` in an isolated `mktemp -d` HOME with its own GPG, XDG, and PATH. |
| Agent plugin packaging        | `uv run --script scripts/validate-agent-plugins.py && uv run --script scripts/test-agent-plugins.py` |
| E2E for Terraform helper      | `make build e2e-terraform`                                     |
| E2E for `install.sh` (network needed) | `make e2e-install`                                             |
| Snapshot release build        | `make release-test` (skips sign, publish, nfpm). Run before merging changes to `.goreleaser.yaml`, `Makefile` release targets, or `tools.go` version pins. CI auto-runs it via `ci-release.yml` when those paths change. |
| Generate completions/docs/man | `make completions`, `make docs`, `make man`                    |
| Interactive sandbox shell     | `make sandbox`                                                 |
| Run everything                | `make all`                                                     |

The pre-push hook runs `make clean test build e2e` — if you commit, you should
expect that to run before push.

### What CI actually runs

Each workflow is path-scoped to its own area. A change touching only one
area triggers only that workflow:

- **`ci.yml`** — Go DAG on `ubuntu-24.04`, `ubuntu-26.04` and `macos-26`. Triggers on
  Go source, `Makefile`, `action.yml`, `.goreleaser.yaml`, `.golangci.yaml`,
  `tools.go`. Runs (in order): `make clean lint build test` → `make build e2e`
  → `make build e2e-terraform` → composite action self-test (default-args
  and init-config variants, both `build-from-source: true`) → `make build
  completions docs man`. Note: `make release-test` is no longer in this
  pipeline — see `ci-release.yml` below.
- **`ci-release.yml`** — `make release-test` (goreleaser snapshot, skips
  sign/publish/nfpm). Triggers only on `.goreleaser.yaml`, `Makefile`,
  `tools.go`, or the workflow file. Run `make release-test` locally
  before merging PRs that touch any of those.
- **`ci-plugin.yml`** — shell tests under `plugin/`, scoped to `plugin/**`.
- **`ci-agent-plugins.yml`** — validates the shared Claude Code/Codex plugin manifests, canonical skills, and version helper.
- **`ci-website.yml`** — Astro build under `website/`, scoped to `website/**`.
- **`e2e-install.yml`** — exercises `scripts/install.sh` against real GH
  releases. Scoped to `scripts/install.sh` + `scripts/e2e-install.sh`.
  Independent of Go (`install.sh` fetches its own binary).
- **`e2e-hermetic.yml`** — re-runs `make e2e` under `step-security/harden-runner`
  (egress blocked) **and** under `unshare --net` with `strace` tracing every
  `connect()` syscall. Any external network call fails the job. Don't break
  this — the proof of hermeticity is the test. PR-only, scoped to Go paths.
- **`e2e-action-post-release.yml`** — POST-release smoke. Reusable workflow
  (`workflow_call`) that runs the action from the checked-out ref (`uses: ./`)
  against a released binary. `release.yml` invokes it on the release commit
  after the release is public, and its `move-v0` job moves the `v0` tag that
  `dotsecenv/dotsecenv@v0` users resolve only after these tests pass.
  `workflow_dispatch`-able for ad-hoc reruns against an arbitrary version
  (`-f version=v0.1.5`).
  PR-time action coverage lives in `ci.yml`'s `e2e-action-default-args`
  and `e2e-action-init-config` jobs instead, which exercise `./` against
  the PR's SHA — this workflow only makes sense after a release exists.
- **`lint-workflows.yml`** — runs `actionlint` on changes under
  `.github/workflows/**`. The only PR-time validation for `release.yml`
  and `e2e-action-post-release.yml`, which are otherwise tag-triggered /
  `workflow_call`-only and never fire pre-merge.
- **`release.yml`** — full release pipeline (tag-triggered; no
  `workflow_dispatch` — releasing is reserved for signed semver tags).
  Its `wait-ci`
  job blocks `goreleaser` until each path-scoped CI workflow (ci.yml,
  e2e-install.yml, ci-plugin.yml, ci-agent-plugins.yml, ci-website.yml,
  lint-workflows.yml) has passed on the tagged SHA — or warns-and-proceeds if a workflow's path
  filter excluded the commit. `ci-release.yml` is intentionally omitted
  from the gate (its goreleaser snapshot duplicates the `goreleaser` job
  about to run). See the workflow's top-of-file DAG comment for stage layout.

### Force-running CI

Every CI workflow except `release.yml` has a `workflow_dispatch:` trigger,
so you can run any of them manually against any branch — path filters are
bypassed for manual dispatches:

```bash
gh workflow run ci.yml --ref my-branch
gh workflow run ci-agent-plugins.yml --ref my-branch
gh workflow run e2e-hermetic.yml --ref my-branch
gh workflow run ci-release.yml --ref my-branch
# etc.
```

To re-run an existing run (without re-pushing), use `gh run rerun <id>`
or the "Re-run all jobs" button in the GitHub UI.

`release.yml` is intentionally NOT dispatchable — releasing is reserved
for signed semver tags a maintainer pushes. To rerun a release
that failed mid-pipeline, fix forward with a patch tag.

## Retracting a bad release

If a release shipped broken binaries, a tag was moved (see the pre-flight
check in `release.yml`), or a published version has to be withdrawn for
any reason, use `scripts/retract-version.sh` rather than deleting the tag.

The script does three things per version:

1. Adds an entry to `go.mod`'s `retract` block. The Go module proxy
   honors this and warns/excludes the version for every Go consumer.
2. Deletes every asset on the corresponding GitHub release (so direct
   `curl`/`wget` and `gh release download` cannot pull retracted
   binaries).
3. Renames the GitHub release to `[RETRACTED] vX.Y.Z`, appends a notice
   to the release body, and flips it to `prerelease: true`. The
   prerelease flag is load-bearing: it excludes the release from
   GitHub's `releases/latest` endpoint, which `install.sh` and the
   packages publish workflow both consult. Without it, retracted
   versions would still resolve as "latest" for anyone running the
   default installer. `[RETRACTED]` is used to match Go's `retract`
   vocabulary in `go.mod` (other ecosystems use "yank" or "deprecate";
   sticking to one term across the project avoids confusion).

The git tag itself is preserved — Go module retraction requires the tag
to remain reachable so existing consumers can resolve it (and now read
the retraction). Tag protection rules block re-creation.

```bash
# Dry-run first to see what will happen.
./scripts/retract-version.sh --dry-run --reason "tag moved" v0.6.11

# Real run; --yes skips the interactive confirmation.
./scripts/retract-version.sh --yes --reason "tag moved" v0.6.11
```

The script is idempotent: re-running for an already-retracted version
edits nothing. It commits the `go.mod` change with a `chore: retract …`
message; push the commit and cut the next semver tag as usual.

Downstream filtering happens automatically once the commit lands:

- The packages publish workflow (`dotsecenv/packages`) reads the
  `retract` block from `go.mod`, derives `get.dotsecenv.com/retracted.txt`,
  and refuses to include retracted versions in apt/yum/arch repos or
  tarball mirrors.
- `scripts/install.sh` fetches `retracted.txt` at install time and
  refuses to install a retracted version. There is no override flag:
  if you need a retracted binary for forensic / replay use, download
  it manually with full awareness of the retraction.

What the script does NOT do — handle manually if needed:

- Update Homebrew tap formula (do it in `homebrew-tap` repo).
- Notify users of a security-relevant retraction (use a GitHub Security
  Advisory; the release-body notice is informational, not a CVE).
- Remove the version from the changelog (keep it visible with a
  `[RETRACTED]` annotation so the historical record is intact).

## Conventions

- **Go version:** `go.mod` carries the language version; `mise.toml` pins the
  toolchain contributors install. They move independently, so read them rather
  than a number written here.
- **FIPS 140-3:** Release binaries set `GOFIPS140=v1.26.0` and `CGO_ENABLED=0`.
  The build is pure-Go; **don't add CGO dependencies**.
- **Vendoring:** Dependencies are vendored. `make build` uses `-mod=vendor`.
  After changing imports, run `go mod tidy && go mod vendor`. `vendor/` is
  marked generated in `.gitattributes`, so GitHub collapses it in PR diffs.
  **Keep the vendor churn out of the way of the real diff:**
  - *Routine bumps* (same module path, no source change — most Renovate PRs):
    land as their own vendor-only PR. Don't fold them into a feature PR.
  - *New dependency for a feature:* vendor it in its own PR first, then build
    the feature on the updated `main`. Adding a dependency can touch hundreds
    of files (#183 vendored bubbletea/lipgloss across 308) and bury the change.
  - *Major upgrade that renames the module path or changes the API* (e.g.
    bubbletea/lipgloss v2, which moved to `charm.land/*`): the vendor bump and
    the code migration are atomic. A vendor-only PR fails `go mod tidy`/build,
    so it can't pass CI alone. Keep one PR, but put the vendored tree in one
    commit and the source migration in another (#187), so the code commit
    reviews on its own.
- **Commit messages:** Conventional Commits, e.g. `feat: behavior.* and
  gpg.program policy fields (last-set-wins)`. Allowed types: `feat`, `fix`,
  `docs`, `chore`, `refactor`, `test`, `ci`, `style`. Breaking changes use
  `!`, e.g. `refactor!: drop SUID mode`. Keep a `Co-Authored-By` trailer on a
  commit when an AI agent helped. GitHub collects those trailers and writes a
  single deduplicated `Co-authored-by:` footer onto the squash commit.
- **The PR title and description become the squash commit.** `main` takes
  squash merges. GitHub uses the PR title as the subject (it appends `(#NNN)`)
  and the PR description as the body. Title the PR as a Conventional Commit.
  Write the description the way you want the commit body to read: Markdown
  headings and prose, not a bulleted list of commits. Leave attribution out of
  the description; GitHub adds the `Co-authored-by:` footer from the commit
  trailers. End the description with a `---` line so that footer is set off by
  a separator.
- **Changelog:** every PR declares its release note in a fenced `release-note`
  block in its description, above the closing `---` line, and leaves the
  changelog pages alone. The squash commit carries the note to `main`, and the
  release PR collects the notes into `website/src/content/docs/changelog.mdx`
  and `docs/changelog.mdx`. The `changelog` skill,
  `.agents/skills/changelog/SKILL.md`, has the format and the release steps.
  `bash .agents/skills/changelog/assess.sh` lists the merged PRs that the
  changelog lacks.
- **Upgrade files:** a change marked breaking (`!`) adds an entry to
  `.releasetools/mind-the-diff/unreleased.md`, in the format of the
  [mind-the-diff convention](https://github.com/releasetools/conventions/blob/main/conventions/mind-the-diff.md);
  `/release:write` writes it. The entry names the places the break touches, a
  read-only check that finds them, the change to make, and a check that the
  change is complete. A break that changes only what a command prints or
  exits with is a notice: the callers to review, and what to look at in each.
  The release renames the file to its version.
- **Two copies of the docs:** `website/src/content/docs/` builds dotsecenv.com
  with Starlight, and `docs/` holds the same pages for Docs7. A PR that changes
  a page in one makes the same change to the other. A new page in `docs/` also goes into the navigation in
  `docs/docs.json`. The `docs/` copy uses Docs7 markup and has no imports:
  `<Note>`, `<Tip>`, `<Warning>` and `<Danger>` replace `<Aside>`,
  `<Tab title="...">` replaces `<TabItem label="...">`, each numbered item
  under `<Steps>` becomes a `<Step title="...">`, `Experimental` becomes
  `<Warning title="Experimental">`, and internal links drop the trailing slash
  (`/concepts/compliance#rsa-keys-are-legacy`). Docs7 cannot run the Astro
  components, so `docs/` holds what `DownloadCommands`, `VersionOutput` and
  `VersionExample` render, with the version written out;
  `scripts/set-docs-version.py X.Y.Z`, part of the release bump, sets it. Compare the two copies of a page before merging:
  only the markup should differ.
- **Marking a feature experimental on the website:** use the shared
  `Experimental` component, don't hand-roll an aside. Import it from
  `website/src/components/Experimental.astro` and put it directly under the
  page's imports, above the first paragraph, so a reader meets it before
  following any instructions:

  ```mdx
  import Experimental from "../../../components/Experimental.astro";

  <Experimental feature="The git credential helper" />
  ```

  `feature` is the sentence subject and defaults to "This feature". The notice
  says the behavior and storage shape can change in any release with no
  deprecation period, and to keep the feature off critical workloads. The
  wording lives in one place so it reads the same everywhere; change the
  component rather than the page. Drop the tag in the same PR that makes the
  feature stable. Currently used by
  `website/src/content/docs/guides/git-credential-helper.mdx`.
- **Branches:** `feat/*`, `fix/*`, `docs/*`, etc. (see `CONTRIBUTING.md`).
- **PRs only:** All changes land on `main` through pull requests. Don't
  push commits directly to `main`, even when your account holds a bypass
  permission. Open a PR against `main` and let CI run.
- **No change without tests:** Every behavior change ships with tests
  that lock the new behavior in. New struct fields, new branches in
  control flow, new flag handling, new error paths — each gets at least
  one test that fails on the unchanged code. Pure refactors that go
  through existing tests are the only exception.
- **Linters:** `golangci-lint` v2.11.4 — pinned because v2.12.x had a
  checksum mismatch on release. Don't bump back to `latest` without verifying.
- **Releases:** Triggered by pushing a signed semver tag. Before tagging, sync
  the two agent plugin manifests with `uv run --script scripts/set-plugin-version.py X.Y.Z`
  and the version in `docs/` with `uv run --script scripts/set-docs-version.py X.Y.Z`,
  validate them with `uv run --script scripts/validate-agent-plugins.py X.Y.Z`, then run the
  CLI reference drift check (`bash .agents/skills/cli-reference-drift/check.sh`; see
  `.agents/skills/cli-reference-drift/SKILL.md`) and resolve any drift.
  `/release:release X.Y.Z` from the release agent plugin opens the release
  pull request and, once it merges, signs the `vX.Y.Z` tag on the merge commit
  and pushes it. Do not move `v0` by hand. The
  `release.yml` workflow runs hermetic e2e first, then GoReleaser, then
  notarizes Darwin archives, then re-signs checksums, then triggers downstream
  repos (`packages`, `homebrew-tap`, `plugin`, `website`). After the GitHub
  Action tests pass on the release commit, its `move-v0` job points the lightweight
  `v0` tag at that commit.
  For initial release-signing key setup or replacement, use
  [`scripts/generate_release_key.sh`](scripts/generate_release_key.sh); see
  [Release signing key](CLAUDE.md#release-signing-key) for its output and CI secrets.
- **Secret naming (CI/CD vault-decryption secrets).** A user feeds a GPG
  private key into CI so dotsecenv can decrypt the committed vault. Name it by
  SCOPE:
  - Repo-scoped (default, a repository secret): `GPG_PRIVATE_KEY` (plus
    `GPG_PASSPHRASE` if the key is passphrase-protected).
  - Org-wide (shared across repos, an organization secret):
    `ORG_GPG_PRIVATE_KEY` (plus `ORG_GPG_PASSPHRASE`).
  - Per-environment: suffix `_DEV`/`_STAGING`/`_PROD`.
  - Keys are ASCII-armored, never base64. Log in by fingerprint
    (`dotsecenv login <FINGERPRINT>`); `DOTSECENV_FINGERPRINT` was removed, so
    don't reintroduce it. A passphrase secret maps to the binary's
    `DOTSECENV_PASSPHRASE` env var.
  - When documenting CI, always say whether a key is repo-scoped or org-wide.
    See the Key Scope concept page
    (`website/src/content/docs/concepts/key-scope.mdx`).
  - **Separate role, leave as-is:** `release.yml` and the `packages` repo's
    `publish.yml` use `secrets.GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` for the
    maintainers' **sign-only** release key (the crazy-max/GoReleaser
    convention). It shares the bare name with a repo-scoped vault key but is a
    different role; don't rename the release secrets.
- **Hooks:** Managed by [lefthook](https://github.com/evilmartians/lefthook).
  `make hooks` installs them. **Don't bypass with `--no-verify`** — fix the
  lint or test failure instead.
- **`pnpm` / Node tooling:** Not applicable to the CLI; don't add `package.json`
  or a Node toolchain. The agent-plugin metadata helpers are dependency-free
  PEP 723 Python scripts run in isolation with `uv`.

## Don't do X

These are grounded in the actual repo state — read the cited file before
making changes that look like they might violate them.

- **Don't reassign `policy.DefaultDir` in production code.** It's a `var` in
  `pkg/dotsecenv/policy/policy.go` (line 31) only so tests can override; see
  the explicit warning in [CLAUDE.md](./CLAUDE.md). Production callers use
  the `Load()` helper.
- **Don't bypass signature verification or skip provenance attestation
  flags.** The release pipeline (`release.yml`) attests every artifact via
  `actions/attest-build-provenance`. The composite action's
  `verify-provenance: true` default is load-bearing for SLSA Build Level 3.
- **Don't commit GPG private keys, real secrets, or vault files containing
  real data.** `.gitignore` excludes `.dotsecenv/` for this reason. Test
  vaults belong under `pkg/dotsecenv/vault/testdata/` with synthetic keys.
- **Don't add CGO dependencies.** Release binaries are pure-Go FIPS
  (`CGO_ENABLED=0`). A CGO dependency would break `GOFIPS140=v1.26.0`,
  fail the hermetic build, and complicate cross-compilation in
  `.goreleaser.yaml`.
- **Don't bypass git hooks (`--no-verify`).** Pre-commit runs `make lint`;
  pre-push runs `make clean test build e2e`. If a hook fails, fix the cause.
- **Don't push directly to `main`.** Branch protection allows bypass for
  some accounts, but the convention is: branch, commit, push the branch,
  open a PR. Direct pushes skip CI gates and review, and force-pushing
  `main` to undo a direct push rewrites public history.
- **Don't mix vendored dependency changes with unrelated logic in one PR.**
  `go mod vendor` can add hundreds of files; bundled with a feature, the real
  change is unreviewable (#183 came to 308 files). Vendor a new or bumped
  dependency in its own PR first, then open the feature PR against the updated
  `main`. The one exception is a major upgrade that also changes the module
  path or API: the vendor and code changes are then atomic, so keep them in
  one PR but split them into a vendor commit and a code commit (#187).
- **Don't modify cryptographic invariants without explicit review.** This
  includes: vault entry signature checks, the SHA-256 hash chain in JSONL
  entries, the append-only writer, multi-recipient PGP encryption, and the
  approved-algorithms allow-list. Tests in
  `pkg/dotsecenv/vault/integration_test.go` and
  `cmd/dotsecenv/security_test.go` lock these in — if your change requires
  changing those tests, surface that explicitly in the PR.
- **Don't alter the hermetic E2E harness so it can reach the network.** The
  whole point is the strace assertion in `.github/workflows/e2e-hermetic.yml`
  proving zero external `connect()` calls.
- **Don't run any of the destructive Tier 3 commands from the
  `dotsecenv:secrets` skill (`secret store`, `secret share`, `secret revoke`,
  `secret forget`, `init`, `login`) unless the user explicitly asked.** See
  `skills/secrets/SKILL.md`.

## Where to find more

| Topic                            | File                                            |
| -------------------------------- | ----------------------------------------------- |
| Long-form user docs              | [README.md](./README.md)                        |
| Release tagging + `policy.d` conventions | [CLAUDE.md](./CLAUDE.md)                        |
| Contribution workflow, branches  | [CONTRIBUTING.md](./CONTRIBUTING.md)            |
| Vulnerability reporting          | [SECURITY.md](./SECURITY.md)                    |
| Code of Conduct                  | [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)      |
| Full docs site (Diátaxis)        | <https://dotsecenv.com>                         |
| Team-lead vault setup tutorial   | <https://dotsecenv.com/tutorials/team-vault-setup/> |
| Audit trail concepts and queries | <https://dotsecenv.com/concepts/audit-trail/>   |
| GPG agent operational reference  | <https://dotsecenv.com/guides/gpg-agent/>       |
| Agent skill: `.secenv` files     | [skills/secenv/SKILL.md](./skills/secenv/SKILL.md) |
| Agent skill: secret operations   | [skills/secrets/SKILL.md](./skills/secrets/SKILL.md) |
| Agent skill: vault maintenance   | [skills/vault/SKILL.md](./skills/vault/SKILL.md) |
| Plugin manifests                 | [.claude-plugin/plugin.json](./.claude-plugin/plugin.json), [.codex-plugin/plugin.json](./.codex-plugin/plugin.json) |
| Composite GitHub Action          | [action.yml](./action.yml)                      |
| Release pipeline                 | [.goreleaser.yaml](./.goreleaser.yaml)          |

## Useful invariants

These properties hold throughout the codebase and you can rely on them when
reasoning about behavior. They are also what reviewers will check.

- **Append-only signed JSONL vault.** Each line is one JSON object: a header
  on line 1, then `identity`, `secret`, or `value` entries. New entries are
  appended; existing entries are never rewritten. The format is documented
  at https://dotsecenv.com/concepts/vault-format/ and implemented in
  `pkg/dotsecenv/vault/`.
- **Every identity, secret, and value entry is individually signed.** The
  signer is recorded in `signed_by` and verified against the identity's
  public key on every read. Validation is performed by `dotsecenv validate`
  and is run on every vault load.
- **SHA-256 hash on every entry.** Entries embed a `hash` field that hashes
  the canonical entry contents; tampering with stored bytes is detected at
  load time independent of the signature.
- **XDG Base Directory compliance.** Config defaults to
  `$XDG_CONFIG_HOME/dotsecenv/config` (typically `~/.config/dotsecenv/config`);
  vaults default to `$XDG_DATA_HOME/dotsecenv/vault`. `DOTSECENV_CONFIG`
  overrides; `-c` overrides everything. See `internal/xdg/`.
- **Stable numeric exit codes.** Defined in
  `pkg/dotsecenv/output/exitcodes.go` and documented at
  https://dotsecenv.com/reference/#exit-codes. Codes
  `0`–`9` map to specific error categories (success, general, config, vault,
  GPG, auth, validation, fingerprint, access denied, algorithm). Don't
  renumber or repurpose them — scripts and CI depend on them.
- **Policy directory at `/etc/dotsecenv/policy.d/`.** Fragments must be
  owned `root:root`, mode `0644` or stricter. Allow-list fields union
  across fragments; scalar fields are last-fragment-wins in lexical order
  (Unix `*.d` convention: `00-base, 50-team, 99-overrides`). See
  [CLAUDE.md](./CLAUDE.md) and the README's "Policy Directory" section.
- **CI secret naming.** A vault-decryption keypair is `GPG_PRIVATE_KEY`
  (repo-scoped) or `ORG_GPG_PRIVATE_KEY` (org-wide), with `_PASSPHRASE` and
  per-env `_DEV/_STAGING/_PROD` variants. The release workflows' sign-only
  `secrets.GPG_PRIVATE_KEY`/`GPG_PASSPHRASE` are a separate role, left
  unchanged. See the "Secret naming" entry under Conventions.
- **Multi-recipient PGP encryption.** A single `value` entry carries one
  ciphertext encrypted to multiple recipients (the union of fingerprints
  in `available_to`). Sharing or revoking access re-encrypts only that
  value entry; previous entries are preserved verbatim. `secret store` on
  an existing key carries the latest entry's recipient set forward (warning
  and prompting when others are on it; `--share`/`--no-share` skip the
  prompt), so rotation never silently narrows access — narrowing is
  `secret revoke`'s job, or an explicit `--no-share`.
- **No identity in policy.** `login` and `vault` are forbidden keys in
  policy fragments — identity is per-user (cryptographically bound to a
  private key) and policy must not erase user vaults. See the policy
  fragment loader in `pkg/dotsecenv/policy/`.

---
name: changelog
description: >
  Write a change's release note in its pull request, and collect the notes
  into the website changelog (website/src/content/docs/changelog.mdx) in the
  release PR. Use when opening a PR (add its release-note block), when
  preparing a release (write the version's section), or to assess which merged
  PRs are missing from the changelog. Triggers on: changelog, release notes,
  release note, changelog entry, add changelog, before release, release PR.
---

# Changelog / Release Notes

A PR declares its release note in its description. The squash merge copies the
description into the commit on `main`, and the release PR collects the notes
into `website/src/content/docs/changelog.mdx` and its Docs7 copy,
`docs/changelog.mdx`. No other PR edits the changelog.

## Declare a note (do this on every PR)

Put one fenced block in the PR description, above its closing `---` line:

````markdown
```release-note
Short, user-facing description
```
````

- Write it for someone reading release notes, not as a commit message.
- Leave out the PR number and the category. The release takes both from the
  squash commit's subject.
- Write `NONE` as the whole note when the change needs no line.

`/release:write` drafts the note and puts the block in the description.

## Write the section (release PR)

In the PR that cuts `vX.Y.Z`:

1. Run `/release:prepare X.Y.Z`, which `/release:release` does for you. It
   lists every commit since the last tag, takes each declared note, and rules
   from the diff on a commit that declares none.
2. Add a `## vX.Y.Z` section above the newest version, in the format below,
   with today's date. Give each note its line, ending with the PR number, and
   put the dependency updates on one line together. If the page has an
   `## Upcoming` section, move its lines into the new section and delete it.
3. Copy the section to `docs/changelog.mdx`. Its internal links drop the
   trailing slash; see "Two copies of the docs" in
   [AGENTS.md](../../../AGENTS.md).
4. Delete the `CHANGELOG.md` that `/release:prepare` writes at the repository
   root. This repository keeps its changelog in the two pages.
5. Run `bash .agents/skills/changelog/assess.sh` and add what it lists.

```mdx
## vX.Y.Z

_Month Day, Year_

### Features

- Short, user-facing description (#PR)

### Bug Fixes

- ... (#PR)

### Other

- ... (#PR)

---
```

Categories follow the Conventional Commit type: `feat` -> **Features**,
`fix` -> **Bug Fixes**, everything else (`docs`, `chore`, `refactor`, `test`,
`ci`, dependency bumps) -> **Other**. Leave out a subsection with no entries.

Then proceed with the tag per [CLAUDE.md](../../../CLAUDE.md) "Release new
version". The optional Twitter/X announcement guidance lives in
[website/CLAUDE.md](../../../website/CLAUDE.md) "Changelog Generation".

## Assess (release PR, or any spot check)

```bash
bash .agents/skills/changelog/assess.sh
```

It lists the commits since the last release tag whose PR number is not in the
changelog above that release, and exits non-zero when there are any. It skips
a commit whose note is `NONE`. Between releases it lists what the next section
has to cover. (Maps commits to PRs via the `(#NN)` suffix that GitHub adds to
squash-merge subjects.)

## Prerequisites

Git with tags available (`git fetch --tags`). No build step is required.

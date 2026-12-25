#!/usr/bin/env bash
#
# Assess changelog completeness.
#
# Lists commits since the last release tag whose PR is NOT recorded in the
# website changelog above that release's section. Run it in the release PR once
# the new section is written, when it should be empty. Between releases it lists
# what the next section has to cover. A commit whose release-note block says
# NONE needs no line and is left out.
#
# Exit codes: 0 = changelog covers everything since the last tag,
#             1 = some commits are missing, 2 = setup error.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && cd ../../.. && pwd)"
CL="$ROOT/website/src/content/docs/changelog.mdx"

command -v git >/dev/null 2>&1 || { echo "error: git not found on PATH" >&2; exit 2; }
[ -f "$CL" ] || { echo "error: changelog not found: $CL" >&2; exit 2; }

git -C "$ROOT" fetch --tags --quiet origin 2>/dev/null || true
LAST="$(git -C "$ROOT" describe --tags --abbrev=0 2>/dev/null || true)"
[ -n "$LAST" ] || { echo "error: no release tags found (git describe --tags)" >&2; exit 2; }
echo "==> last release tag: $LAST"

grep -qE "^## ${LAST//./\\.}( |\$)" "$CL" \
  || { echo "error: no '## $LAST' section in $CL" >&2; exit 2; }

# PR numbers recorded above the last release's section.
recorded="$(awk -v last="$LAST" '$1 == "##" && $2 == last {exit} {print}' "$CL" \
  | grep -oE '#[0-9]+' | tr -d '#' | sort -u || true)"

echo
echo "==> commits since ${LAST} not in the changelog above it:"
missing=0
while read -r sha subject; do
  [ -n "$sha" ] || continue
  pr="$(printf '%s' "$subject" | grep -oE '\(#[0-9]+\)$' | grep -oE '[0-9]+' || true)"
  if [ -n "$pr" ] && printf '%s\n' "$recorded" | grep -qx "$pr"; then
    continue
  fi
  note="$(git -C "$ROOT" log -1 --pretty='%b' "$sha" | tr -d '\r' \
    | awk '/^```release-note *$/ {f=1; next} /^```/ {f=0} f')"
  [ "$note" != "NONE" ] || continue
  printf '  %-10s %s\n' "${pr:+#$pr}" "$subject"
  missing=$((missing + 1))
done < <(git -C "$ROOT" log "${LAST}..HEAD" --pretty='%h %s')

echo
if [ "$missing" -ne 0 ]; then
  echo "RESULT: ${missing} commit(s) since ${LAST} are not in the changelog." >&2
  echo "Add an entry for each (see .agents/skills/changelog/SKILL.md) before releasing." >&2
  exit 1
fi
echo "RESULT: the changelog covers every commit since ${LAST}."

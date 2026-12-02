#!/usr/bin/env bash
# Every workspace crate whose source changed since the last release tag must
# carry a new version, or crates.io keeps serving the old source under the same
# number while the tag says otherwise (rg-frontend-rust 1.5.0 vs the syn 3
# change, found in R4). Run in the release dry run:
#
#   scripts/check-crate-versions.sh [BASE_TAG]     (default: the newest v* tag)
#
# "Source" is src/ plus build.rs and the crate's Cargo.toml dependency tables;
# the version line itself is excluded. Exit 1 lists each offender.
set -euo pipefail
cd "$(dirname "$0")/.."
base="${1:-$(git tag --list 'v[0-9]*' --sort=-v:refname | head -n1)}"
[ -n "$base" ] || { echo "no base tag" >&2; exit 2; }
version_of() { # ref path -> version
  git show "$1:$2" 2>/dev/null | sed -n 's/^version *= *"\(.*\)"/\1/p' | head -n1
}
fail=0
for toml in crates/*/Cargo.toml; do
  dir="$(dirname "$toml")"
  old="$(version_of "$base" "$toml")"
  new="$(version_of HEAD "$toml")"
  [ -n "$old" ] || continue                        # crate is new since BASE_TAG
  changed="$(git diff --name-only "$base" HEAD -- "$dir/src" "$dir/build.rs" | wc -l)"
  deps="$(git diff "$base" HEAD -- "$toml" | { grep -E '^[+-]' || true; } | { grep -vE '^(\+\+\+|---)' || true; } | { grep -vE '^[+-]version *=' || true; } | wc -l)"
  if [ "$((changed + deps))" -gt 0 ] && [ "$old" = "$new" ]; then
    echo "NOT BUMPED  $dir: $old at $base and at HEAD, but $changed source file(s) and $deps manifest line(s) changed" >&2
    fail=1
  fi
done
[ "$fail" -eq 0 ] && echo "crate versions: every changed crate is bumped since $base"
exit "$fail"

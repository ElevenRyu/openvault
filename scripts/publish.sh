#!/bin/bash
# Publish openvault for macOS: build one merged commit, sign, notarize, release.
#
#   scripts/publish.sh [COMMIT]             the head of main, or an older commit of it
#   scripts/publish.sh --rehearse [COMMIT]  everything except the release, for any
#                                           pushed commit. Signed under another
#                                           identifier, so that no Mac installs it
#
# Only for the publisher's Mac. It needs the Developer ID key in the login Keychain,
# the App Store Connect key in openvault (Touch ID or the iPhone, once per run) and
# gh signed in as the owner of the repository. None of them leaves this Mac.
#
# Once per clone, which key may ask Apple to notarize:
#   git config openvault.notaryKey KEY_ID        (held as appstore-connect/key-<key_id>)
#   git config openvault.notaryIssuer ISSUER_ID
set -euo pipefail
export LC_ALL=C

repo=ElevenRyu/openvault
url=https://github.com/$repo.git
team=5KN84G3HTQ
identifier=io.github.elevenryu.openvault
asset=openvault-macos-arm64

say() { printf '\033[1m==> %s\033[0m\n' "$*" >&2; }
die() { printf 'publish: %s\n' "$*" >&2; exit 1; }

rehearse=
if [ "${1:-}" = --rehearse ]; then
  rehearse=1
  # What is not merged and reviewed must not pass as an update, ever: a notarized
  # file with the real identifier would.
  identifier=$identifier.rehearsal
  shift
fi
[ $# -le 1 ] || die "usage: scripts/publish.sh [--rehearse] [COMMIT]"
case "${1:-}" in -*) die "unknown option $1" ;; esac
[ "$(uname -sm)" = "Darwin arm64" ] || die "needs a Mac with Apple silicon"

here=$(cd "$(dirname "$0")" && pwd)
notary_key=$(git -C "$here" config openvault.notaryKey) || die "set openvault.notaryKey (see the top of this script)"
notary_issuer=$(git -C "$here" config openvault.notaryIssuer) || die "set openvault.notaryIssuer (see the top of this script)"
identity=$(security find-identity -v -p codesigning |
  awk -v t="($team)\"" '/"Developer ID Application: / && index($0, t) { print $2; exit }')
[ -n "$identity" ] || die "no Developer ID Application certificate of team $team in the Keychain"

# Only for the gh commands below: `gh auth switch` would change every other project,
# and neither the build nor the new program should see the token.
unset GH_TOKEN GITHUB_TOKEN
token=$(gh auth token --user "${repo%%/*}") || die "gh is not signed in as ${repo%%/*}"
gh() { GH_TOKEN=$token command gh "$@"; }

work=$(mktemp -d)
draft=
unchecked=
# draft, public, none, or unknown
state() {
  local all
  all=$(gh api --paginate "repos/$repo/releases" --jq '.[] | "\(.tag_name) \(.draft)"') || { echo unknown; return; }
  case $(awk -v t="$1" '$1 == t { print $2; exit }' <<<"$all") in
    true) echo draft ;;
    false) echo public ;;
    *) echo none ;;
  esac
}
# What the owner has to know and do about release $1, as GitHub has it now.
advice() {
  local as="GH_TOKEN=\$(gh auth token --user ${repo%%/*}) gh release"
  case $(state "$1") in
    draft) echo "$1 is a draft, which no Mac sees. Delete it before the next run: $as delete $1 -R $repo --yes" ;;
    public) echo "$1 is PUBLIC and Macs install it. To withdraw it: $as edit $1 -R $repo --draft=true" ;;
    none) echo "there is no release $1" ;;
    *) echo "$1 may be public: GitHub does not answer. Look at https://github.com/$repo/releases" ;;
  esac
}
cleanup() {
  # Look first: gh can fail after GitHub has done what it was asked.
  if [ -n "$draft" ]; then
    case $(state "$draft") in
      draft) gh release delete "$draft" -R "$repo" --yes >&2 || echo "publish: $(advice "$draft")" >&2 ;;
      none) ;;
      *) echo "publish: $(advice "$draft")" >&2 ;;
    esac
  fi
  # Also after Ctrl-C.
  [ -z "$unchecked" ] || echo "publish: the published file was not confirmed. $(advice "$unchecked")" >&2
  rm -rf "$work"
}
trap cleanup EXIT

# ------------------------------------------------------------- which commit
src=$work/src
g() { GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 /usr/bin/git -C "$src" "$@"; }
mkdir "$src"
g init --quiet
g fetch --quiet --no-tags "$url" refs/heads/main:refs/remotes/origin/main
if [ $# -eq 1 ]; then
  # GitHub only hands out whole commit ids.
  commit=$(git -C "$here" rev-parse --verify "$1^{commit}") || die "no commit $1"
  g fetch --quiet --no-tags "$url" "$commit" || die "$commit is not on GitHub"
else
  commit=$(g rev-parse origin/main)
fi
say "commit $(g log -1 --format='%H %s' "$commit")"

latest=$(gh api "repos/$repo/releases" --jq '[.[] | select(.draft or .prerelease | not)][0].tag_name // ""')
if [ -n "$rehearse" ]; then
  say "rehearsal: not checking main and CI, and not publishing"
else
  g merge-base --is-ancestor "$commit" origin/main || die "$commit is not on main"
  ci=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$commit&event=push&branch=main" \
    --jq '.workflow_runs[0] | "\(.status) \(.conclusion)"')
  [ "$ci" = "completed success" ] || die "CI is not green for $commit on main (${ci:-no run})"
  if [ -n "$latest" ]; then
    # `update` refuses anything that is not newer, so publishing it helps nobody.
    old=$(gh api "repos/$repo/commits/$latest" --jq .sha)
    [ "$old" != "$commit" ] || die "$commit is published already, as $latest"
    g merge-base --is-ancestor "$old" "$commit" || die "$commit is older than the release $latest"
  fi
fi

# ------------------------------------------------------------------- build
g -c advice.detachedHead=false checkout --quiet "$commit"
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$src/Cargo.toml" | head -1)
tag=v$version-$(g rev-list --count "$commit")
[ -n "$rehearse" ] || [ "$(state "$tag")" = none ] || die "$(advice "$tag")"
for tools in "$HOME/.cargo/bin" /opt/homebrew/bin /opt/homebrew/opt/rustup/bin /usr/local/bin; do
  [ -x "$tools/cargo" ] && [ -x "$tools/rustc" ] && break
done
[ -x "$tools/cargo" ] || die "no cargo"
mkdir "$work/home" "$work/cargo" "$work/tmp"
say "building $tag"
# Nothing of this account's environment or cargo configuration reaches the build.
(cd / && env -i PATH="/usr/bin:/bin:/usr/sbin:/sbin:$tools" HOME="$work/home" \
  CARGO_HOME="$work/cargo" RUSTUP_HOME="$HOME/.rustup" TMPDIR="$work/tmp" RUSTC="$tools/rustc" \
  RUSTFLAGS="--remap-path-prefix=$src=/build --remap-path-prefix=$work/cargo=/cargo" \
  OPENVAULT_BUILD_COMMIT="$commit" \
  "$tools/cargo" build --release --locked --bin openvault \
  --manifest-path "$src/Cargo.toml" --target-dir "$work/target")
[ -z "$(g status --porcelain)" ] || die "the build changed the sources"
out=$here/../target/publish/$tag
mkdir -p "$out"
out=$(cd "$out" && pwd)
bin=$out/$asset
cp "$work/target/release/openvault" "$work/$asset"

# --------------------------------------------------------- sign, notarize
say "signing"
codesign --force --sign "$identity" --identifier "$identifier" \
  --options runtime --timestamp "$work/$asset"
ditto -c -k "$work/$asset" "$work/$asset.zip"
say "notarizing: approve the App Store Connect key with Touch ID or on the iPhone"
# It runs openvault itself, so that nothing here is started with the key.
/usr/bin/python3 -I "$here/notarize.py" \
  "appstore-connect/key-$(tr '[:upper:]' '[:lower:]' <<<"$notary_key")" \
  "$notary_key" "$notary_issuer" "$work/$asset.zip" || die "not notarized"

# Apple accepted it. Wait until it hands out the ticket, by asking its server the way
# `stapler` does. Not with codesign: macOS remembers a "no" for a while, so asking too
# early makes the real check below fail although the ticket is there.
cdhash=$(codesign -d -vvv "$work/$asset" 2>&1 | sed -n 's/^CDHash=//p')
[ -n "$cdhash" ] || die "the signed program has no code hash"
ticket() {
  curl -q -fsS --proto '=https' -H 'Content-Type: application/json' \
    -d "{\"records\":[{\"recordName\":\"2/2/$cdhash\"}]}" \
    https://api.apple-cloudkit.com/database/1/com.apple.gk.ticket-delivery/production/public/records/lookup |
    grep -q '"signedTicket"'
}
say "waiting for Apple's ticket, for up to an hour"
for ((n = 0; ; n++)); do
  ! ticket || break
  [ "$n" -lt 120 ] || die "Apple still has no ticket for $cdhash"
  sleep 30
done

# The program's own check, the one `openvault update` makes on the other Macs.
check() {
  local said i
  for i in 1 2 3 4 5 6 7 8; do
    if said=$("$work/$asset" __verify-release ${rehearse:+--rehearsal} "$1" 2>"$work/why"); then
      [ "$said" = "$commit (build ${tag##*-})" ] || die "the program says it is $said"
      return 0
    fi
    sleep 15
  done
  cat "$work/why" >&2
  return 1
}
check "$work/$asset" || die "the signed program does not pass the check of \`openvault update\`"
mv "$work/$asset" "$bin"
ln -s "$bin" "$work/$asset"
(cd "$out" && shasum -a 256 "$asset" >SHA256SUMS)
say "signed, notarized and verified: $bin"
cat "$out/SHA256SUMS"
if [ -n "$rehearse" ]; then
  ! "$bin" __verify-release "$bin" 2>/dev/null || die "a rehearsal passes as an update; delete $bin"
  say "rehearsal done: \`openvault update\` refuses this file, and nothing was published"
  exit 0
fi

# ----------------------------------------------------------------- release
cat >"$work/notes.md" <<NOTES
Built from $commit on the publisher's Mac with $("$tools/rustc" --version), signed with
Developer ID (team $team) and notarized by Apple.

Update: \`openvault update\`. New Mac: see [Install](https://github.com/$repo#readme).
NOTES
[ -z "$latest" ] || echo "
Changes: https://github.com/$repo/compare/$latest...$tag" >>"$work/notes.md"

# A draft is invisible, so no Mac can see a half uploaded release.
say "uploading $tag"
draft=$tag
gh release create "$tag" -R "$repo" --draft --target "$commit" --title "$tag" \
  --notes-file "$work/notes.md" "$bin" "$out/SHA256SUMS" >&2
mkdir "$work/draft"
gh release download "$tag" -R "$repo" -D "$work/draft"
cmp "$bin" "$work/draft/$asset" && cmp "$out/SHA256SUMS" "$work/draft/SHA256SUMS" ||
  die "GitHub stored something else"
gh release edit "$tag" -R "$repo" --draft=false --latest >&2 ||
  [ "$(state "$tag")" = public ] || die "could not publish $tag"
unchecked=$tag
draft=

# Now the way every other Mac gets it.
say "checking the published file"
for i in 1 2 3 4 5 6 7 8; do
  if curl -q -fsSL --proto '=https' --proto-redir '=https' -o "$work/public" \
    "https://github.com/$repo/releases/latest/download/$asset" &&
    cmp -s "$bin" "$work/public" && check "$work/public" && "$bin" update --check >&2; then
    unchecked=
    say "published: https://github.com/$repo/releases/tag/$tag"
    exit 0
  fi
  sleep 15
done
gh release edit "$tag" -R "$repo" --draft=true >&2 || true
die "the published file does not pass"

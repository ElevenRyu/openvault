#!/bin/sh
# Install the published openvault on a Mac, or switch one built from source to it:
#
#   curl -fsSL https://raw.githubusercontent.com/ElevenRyu/openvault/main/install.sh | sh
#
# Needs no Xcode, Rust or Apple account. Afterwards `openvault update` keeps it up to
# date. The program is checked like `openvault update` does it, before it is run:
# signed with Developer ID by openvault's publisher, and notarized by Apple.
set -eu

url=https://github.com/ElevenRyu/openvault/releases/latest/download/openvault-macos-arm64
requirement='identifier "io.github.elevenryu.openvault" and anchor apple generic
  and certificate 1[field.1.2.840.113635.100.6.2.6] exists
  and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
  and certificate leaf[subject.OU] = "5KN84G3HTQ" and notarized'

die() { echo "install: $*" >&2; exit 1; }

# A compiled program, or a link to one.
program() {
  case $(/usr/bin/file -bL "$1") in *Mach-O*) ;; *) return 1 ;; esac
}

main() {
  [ "$(uname -s)" = Darwin ] || die "this is for Macs; on Linux use cargo (see the README)"
  # Not `uname -m`: a shell under Rosetta says x86_64 on Apple silicon too.
  [ "$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ] ||
    die "there is no published version for Intel Macs; use cargo (see the README)"

  # Replace the one in use, whatever links to it; otherwise ~/.local/bin.
  found=$(command -v openvault || true)
  target=${found:-$HOME/.local/bin/openvault}
  while [ -L "$target" ]; do
    link=$(readlink "$target")
    case $link in /*) target=$link ;; *) target=$(dirname "$target")/$link ;; esac
  done
  # A script of your own that starts openvault is not ours to replace.
  [ ! -e "$target" ] || program "$target" ||
    die "$target is not openvault itself but a script or something else; nothing was changed"
  dir=$(dirname "$target")
  mkdir -p "$dir"

  # In the same folder, so that the last step is one rename.
  new=$(mktemp "$dir/.openvault.install-XXXXXX")
  trap 'rm -f "$new"' EXIT
  trap 'exit 1' HUP INT TERM
  echo "Downloading openvault"
  /usr/bin/curl -q -fsSL --proto '=https' --proto-redir '=https' -o "$new" "$url" ||
    die "the download failed; nothing was changed"
  /usr/bin/codesign --verify --strict --all-architectures --check-notarization \
    "-R=$requirement" "$new" ||
    die "this is not openvault as its publisher signed it, or Apple cannot be reached; nothing was changed"
  chmod 755 "$new"

  # The session agent only serves the program that started it.
  [ -z "$found" ] || "$found" lock 2>/dev/null || true
  mv -f "$new" "$target"
  # `ov` is the same program: a copy of the old version must not stay behind, here or
  # elsewhere on the PATH. Scripts and other programs of that name are left alone.
  [ -e "$dir/ov" ] || [ -n "$(command -v ov)" ] || ln -sf openvault "$dir/ov"
  old_ifs=$IFS
  IFS=:
  for d in $dir $PATH; do
    for name in ov openvault; do
      other=$d/$name
      [ -x "$other" ] && [ ! "$other" -ef "$target" ] && program "$other" || continue
      case $("$other" --version </dev/null 2>/dev/null) in "openvault "*) ;; *) continue ;; esac
      if [ "$d" = "$dir" ]; then link=openvault; else link=$target; fi
      if [ "$name" = ov ] && ln -sf "$link" "$other" 2>/dev/null; then
        echo "Linked $other to the new version"
      else
        echo "install: $other is another, older openvault; delete it" >&2
      fi
    done
  done
  IFS=$old_ifs
  echo "Installed $target"
  "$target" --version
  if [ -z "$found" ]; then
    case ":$PATH:" in
      *":$dir:"*) ;;
      *) echo "Add $dir to your PATH." ;;
    esac
  fi
}

# Called on the last line, so a download of this script that breaks off does nothing.
main

#!/bin/sh
# Pack a trueroot binary, the systemd units, the config profiles, the Sigma
# rule packs, the install scripts and the licences into
# <outdir>/<name>.tar.gz. The archive holds one directory, <name>, whose
# SHA256SUMS lists every other file in it; install.sh checks that list before
# it changes a host.
#
# usage: pack.sh <binary> <name> <outdir>
set -eu

[ $# -eq 3 ] || {
	echo "usage: $0 <binary> <name> <outdir>" >&2
	exit 64
}
bin=$1
name=$2
outdir=$3
HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
REPO=$(CDPATH='' cd -- "$HERE/.." && pwd)
[ -s "$REPO/THIRD-PARTY-LICENSES" ] || {
	echo "$REPO/THIRD-PARTY-LICENSES is missing or empty: run cargo xtask licences" >&2
	exit 1
}

work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
top=$work/$name
mkdir -p "$top/systemd" "$outdir"
install -m 0755 "$bin" "$top/trueroot"
install -m 0755 "$HERE/install.sh" "$HERE/uninstall.sh" "$top/"
install -m 0644 "$HERE"/systemd/* "$top/systemd/"
# Whole directories, so a new profile, pack or rule needs no change here.
cp -R "$HERE/profiles" "$REPO/crates/trueroot/assets/sigma" "$top/"
chmod -R u=rwX,go=rX "$top/profiles" "$top/sigma"
install -m 0644 "$REPO/LICENSE-MIT" "$REPO/NOTICE" "$REPO/THIRD-PARTY-LICENSES" \
	"$REPO/crates/trueroot-ebpf/LICENSE-GPL-2.0" "$top/"
# shellcheck disable=SC2094 # find leaves SHA256SUMS out
(cd "$top" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs sha256sum >SHA256SUMS)
chmod 0644 "$top/SHA256SUMS"

# Same inputs, same archive: fixed order, owner and times.
tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
	-cf - "$name" | gzip -n >"$outdir/$name.tar.gz"
echo "$outdir/$name.tar.gz"

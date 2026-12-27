#!/bin/sh
# Packs a finished program. Runs as root in a container or on a runner of the same architecture:
# "deb" on Debian or Ubuntu with debhelper, "apk" on Alpine with abuild.
#
# Usage: build.sh deb|apk <program> <revision> <directory for the result>
#   SOURCE_DATE_EPOCH    the time in the packages, so that two builds give the same bytes
#   PACKAGER_PRIVKEY     apk only: the RSA key that signs the package and the index
set -eu
kind=$1 program=$(realpath "$2") revision=$3
mkdir -p "$4"; result=$(realpath "$4")
here=$(cd "$(dirname "$0")" && pwd)
: "${SOURCE_DATE_EPOCH:?is needed}"
export SOURCE_DATE_EPOCH
umask 022
version=$("$program" --version | awk '{print $2}')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build=$work/pacod-gate
mkdir -p "$build/systemd/sysusers" "$build/systemd/tmpfiles"
cp "$program" "$build/pacod-gate"
cp "$here"/systemd/*.service "$build/systemd/"
cp "$here/systemd/pacod-gate.sysusers" "$build/systemd/sysusers/pacod-gate.conf"
cp "$here/systemd/pacod-gate.tmpfiles" "$build/systemd/tmpfiles/pacod-gate.conf"
cp "$here/config.example.toml" "$build/"
cp -r "$here/openrc" "$build/"

case $kind in
deb)
	cp -r "$here/debian" "$build/debian"
	cat > "$build/debian/changelog" <<C
pacod-gate ($version-$revision) stable; urgency=medium

  * Release $version, see https://github.com/pacod22/pacod-gate/releases

 -- pacod-gate project <packages@pacod-gate.invalid>  $(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")
C
	(cd "$build" && dpkg-buildpackage --build=binary --no-sign)
	cp "$work"/pacod-gate_*.deb "$result/"
	;;
apk)
	: "${PACKAGER_PRIVKEY:?is needed}"
	cp "$here"/alpine/pacod-gate.* "$build/"
	sed -e "s/@VERSION@/$version/" -e "s/@REVISION@/$revision/" "$here/alpine/APKBUILD" > "$build/APKBUILD"
	(cd "$build" && REPODEST=$work/out abuild -F -d)
	mkdir -p "$result/$(apk --print-arch)"
	cp "$work"/out/*/"$(apk --print-arch)"/*.apk "$result/$(apk --print-arch)/"
	;;
*) echo "deb or apk" >&2; exit 2 ;;
esac

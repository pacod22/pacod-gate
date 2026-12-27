#!/bin/sh
# Makes a signed package source from finished packages: static files for any web server.
#
# Usage: repository.sh apt <directory with .deb files> <id of the OpenPGP key>
#        repository.sh apk <directory with <architecture>/*.apk>   (key in PACKAGER_PRIVKEY)
set -eu
cd "$2"
case $1 in
apt)
	mkdir -p pool
	for file in ./*.deb; do [ ! -e "$file" ] || mv "$file" pool/; done
	for arch in amd64 arm64; do
		mkdir -p "dists/stable/main/binary-$arch"
		apt-ftparchive --arch "$arch" packages pool > "dists/stable/main/binary-$arch/Packages"
		gzip -9nkf "dists/stable/main/binary-$arch/Packages"
	done
	# Refused after 30 days, so nobody can hide a new version for long. CI signs again every week.
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=pacod-gate \
		-o APT::FTPArchive::Release::Label=pacod-gate \
		-o APT::FTPArchive::Release::Suite=stable \
		-o APT::FTPArchive::Release::Codename=stable \
		-o APT::FTPArchive::Release::Architectures="amd64 arm64" \
		-o APT::FTPArchive::Release::Components=main \
		-o APT::FTPArchive::Release::Valid-Until="$(LC_ALL=C date -u -R -d '+30 days' | sed 's/+0000/UTC/')" \
		release dists/stable > Release.new
	mv Release.new dists/stable/Release
	gpg --batch --yes --local-user "$3" --clearsign -o dists/stable/InRelease dists/stable/Release
	gpg --batch --yes --local-user "$3" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
	gpg --batch --yes --export "$3" > pacod-gate.gpg
	;;
apk)
	for arch in */; do
		(cd "$arch" && apk index --quiet --rewrite-arch "${arch%/}" -o APKINDEX.new.tar.gz ./*.apk &&
			abuild-sign -q -k "$PACKAGER_PRIVKEY" APKINDEX.new.tar.gz && mv APKINDEX.new.tar.gz APKINDEX.tar.gz)
	done
	;;
*) echo "apt or apk" >&2; exit 2 ;;
esac

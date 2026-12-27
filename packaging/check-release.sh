#!/bin/sh
# Refuses a release whose version or date does not fit.
#
# Usage: check-release.sh <tag>
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)
[ "$1" = "v$version" ] || { echo "the tag is $1, but Cargo.toml has $version"; exit 1; }
# The moment from which a device with a wrong clock checks certificates, see docs/adr/0022.
released=$(sed -n 's/^const RELEASED: u64 = \([0-9_]*\);$/\1/p' crates/resolver/src/tls.rs | tr -d _)
commit=$(git log -1 --format=%ct)
age=$(((commit - released) / 86400))
if [ "$released" -gt "$((commit + 86400))" ] || [ "$age" -gt 14 ]; then
	echo "RELEASED in crates/resolver/src/tls.rs is $age days older than this commit: set it to today"
	exit 1
fi

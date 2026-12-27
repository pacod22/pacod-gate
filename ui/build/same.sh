#!/bin/sh
# Compares two directories with built files. Not the compressed bytes: they depend on the version of zlib.
set -eu
for file in index.html app.js app.css icon.svg; do
	for directory in "$1" "$2"; do gzip -dc "$directory/$file.gz" | sha256sum; done | uniq | wc -l | grep -qx ' *1' ||
		{ echo "$file is different; run: npm run build" >&2; exit 1; }
done
[ "$(ls "$1")" = "$(ls "$2")" ] || { echo "the files have other names" >&2; exit 1; }
echo "the built files are the same"

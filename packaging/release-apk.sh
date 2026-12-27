#!/bin/sh
# Builds and signs the package and the index for Alpine. Runs in a new container of Alpine, which
# is the only place where the key is written to.
#
# Usage: APK_SIGNING_KEY=<RSA key as PEM> release-apk.sh <program> <directory for the result>
set -eu
here=$(cd "$(dirname "$0")" && pwd)
apk add --quiet abuild openssl
key=$(mktemp -d)
(umask 077; printf '%s\n' "$APK_SIGNING_KEY" > "$key/pacod-gate.rsa")
unset APK_SIGNING_KEY
# The name of the file stands in the signature: /etc/apk/keys/pacod-gate.rsa.pub on the devices.
openssl rsa -in "$key/pacod-gate.rsa" -pubout -out "$key/pacod-gate.rsa.pub" 2>/dev/null
cp "$key/pacod-gate.rsa.pub" /etc/apk/keys/
export PACKAGER_PRIVKEY="$key/pacod-gate.rsa"
sh "$here/alpine/pacod-gate.pre-install"
"$here/build.sh" apk "$1" 0 "$2"
"$here/repository.sh" apk "$2"
cp /etc/apk/keys/pacod-gate.rsa.pub "$2/pacod-gate-$(apk --print-arch).rsa.pub"

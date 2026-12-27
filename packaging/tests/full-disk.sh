#!/bin/sh
# Tests that a full disk does not lock the administrator out, and that nothing changes without an entry
# in the audit log. Needs a small file system of its own, which it fills.
#
# Usage: full-disk.sh <program> <empty directory on a file system of 6 to 20 MB>
set -eu
program=$1
state=$2/state
gate() { "$program" "$@" --state "$state"; }
fail() { echo "FAILED: $1"; ls -ln "$state/control/audit"; df "$state"; exit 1; }
entries() { cat "$state"/control/audit/*.log | wc -l; }
fill() {
	cat /dev/zero >> "$state/../filler" 2>/dev/null || true
	[ "$(df -P "$state" | awk 'NR == 2 { print $4 }')" = 0 ] || fail "the disk is not full"
}

printf '[[upstream]]\nurl = "udp://192.0.2.53"\n' > /tmp/one.toml
(cat /tmp/one.toml; printf '[log]\nlevel = "off"\n') > /tmp/two.toml
gate apply /tmp/one.toml
gate apply /tmp/two.toml
[ -s "$state/control/audit/reserve" ] || fail "there is no reserve"
fill
gate rollback || fail "no way back on a full disk"
[ "$(entries)" = 3 ] || fail "the way back has no entry"
gate audit > /dev/null || fail "a false alarm on a full disk"

# Until the reserve is used up too. Then nothing may change any more.
fill
count=3
while gate note-firewall activate 2> /tmp/said; do
	count=$((count + 1))
	fill
	[ $count -lt 100 ] || fail "the disk is never full"
done
[ ! -e "$state/control/audit/reserve" ] || fail "refused, although there is a reserve"
grep -q 'nothing was changed, because the audit log cannot be written' /tmp/said || { cat /tmp/said; fail "another error"; }
[ "$(entries)" = $count ] || fail "a change without an entry, or an entry without a change"
gate audit > /dev/null || fail "a false alarm after a refused change"

rm "$state/../filler"
gate apply /tmp/two.toml || fail "no change after the disk has room again"
[ -s "$state/control/audit/reserve" ] || fail "the reserve does not come back"
gate audit > /dev/null || fail "a false alarm in the end"
echo "full disk: everything as expected"

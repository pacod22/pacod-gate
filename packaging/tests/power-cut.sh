#!/bin/sh
# Switches a virtual machine off while its DHCP server gives addresses to many devices, starts it again, and
# compares: each address that a device was told must still belong to it. Its clock is wrong at the start, and
# is corrected later, as on small computers without a battery. The machine has no network outside.
# Runs as root in a container of Alpine that is thrown away. Emulates the processor, so it needs no rights.
#
# Usage: power-cut.sh <program> [<rounds>]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
arch=$(uname -m)
work=$(mktemp -d)
fail() { echo "FAILED: $1"; tail -n 40 "$work/log" | cut -c1-200; exit 1; }
apk add --quiet "qemu-system-$arch" linux-virt e2fsprogs cpio coreutils

# The system in the machine: Alpine with Python, the program, the modules, and one script as its first process.
root=$work/root
mkdir -p "$root/etc/apk"
cp -r /etc/apk/keys /etc/apk/repositories "$root/etc/apk/"
apk add --quiet --root "$root" --initdb --no-scripts alpine-baselayout busybox musl python3 iproute2 setpriv
[ -e "$root/bin/sh" ] || ln -s busybox "$root/bin/sh"
cp "$1" "$root/usr/bin/pacod-gate"
cp "$here/dhcp-load.py" "$here/../systemd/pacod-gate.tmpfiles" "$root/"
mkdir -p "$root/lib/modules"
cp -r /lib/modules/*-virt "$root/lib/modules/"
cat > "$root/init" <<'S'
#!/bin/busybox sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
/bin/busybox --install -s
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
for module in virtio_pci virtio_mmio virtio_blk ext4 af_packet bridge veth; do modprobe $module; done
state=/var/lib/pacod-gate
mkdir -p $state /tmp; mount -t ext4 /dev/vda $state || echo "NO DISK"
addgroup -S pacod-gate
for user in pacod-gate pacod-gate-dns pacod-gate-dhcp pacod-gate-gateway; do adduser -S -D -H -G pacod-gate $user; done
ip link set lo up
ip link add lan0 type bridge; ip link set lan0 address 02:00:00:00:00:01 up; ip addr add 10.80.0.1/22 dev lan0
ip link add load0 type veth peer name load1; ip link set load0 master lan0 up; ip link set load1 up
if [ ! -e $state/current ]; then
	chown pacod-gate:pacod-gate $state
	grep '^d ' /pacod-gate.tmpfiles | while read -r _ path mode user group _; do
		mkdir -p "$path"; chmod "$mode" "$path"; chown "$user:$group" "$path"
	done
	printf '[server]\nlisten = ["10.80.0.1:53"]\n[[upstream]]\nurl = "udp://192.0.2.53"\n[[dhcp]]\ninterface = "lan0"\nrange = ["10.80.0.10", "10.80.3.250"]\n' > /tmp/config
	pacod-gate apply /tmp/config; sync
fi
date -s 2020-01-01 > /dev/null
setpriv --reuid pacod-gate-dhcp --regid pacod-gate --clear-groups --inh-caps -all,+net_bind_service,+net_raw \
	--ambient-caps -all,+net_bind_service,+net_raw pacod-gate dhcp &
until pacod-gate status | grep -q ' addresses in use'; do sleep 0.2; done
echo "STORED BEGIN"; pacod-gate leases; echo "STORED END"
date -s 2031-01-01 > /dev/null; sleep 3; echo "LATER $(pacod-gate leases | grep -c "^10[.]") END"
TELL=1 SPREAD=10 python3 /dhcp-load.py load1 200 600 "$(($(grep -o 'round=[0-9]*' /proc/cmdline | cut -d= -f2) * 200))"
echo "ALL CONFIRMED"
sleep 600
S
chmod +x "$root/init"
(cd "$root" && find . | cpio -o -H newc --quiet | gzip -1) > "$work/initrd"
truncate -s 64M "$work/disk"; mkfs.ext4 -q "$work/disk"
case $arch in aarch64) machine="-machine virt -cpu max,pauth=off" console=ttyAMA0 ;; *) machine="-machine q35 -cpu max" console=ttyS0 ;; esac

# Starts the machine; its output goes to the log.
start() {
	# shellcheck disable=SC2086
	"qemu-system-$arch" $machine -smp 2 -m 768 -nic none -display none -monitor none -serial "file:$work/log" -no-reboot \
		-kernel /boot/vmlinuz-virt -initrd "$work/initrd" -append "console=$console quiet panic=-1 round=$1" \
		-drive "file=$work/disk,format=raw,if=virtio,cache=writeback" 2> "$work/qemu" &
	qemu=$!
}
# Waits up to two minutes for so many lines with this text.
wait_for() {
	for _ in $(seq 6000); do
		[ "$(grep -c "$1" "$work/log" 2> /dev/null)" -ge "$2" ] && return 0
		kill -0 $qemu 2> /dev/null || { cat "$work/qemu"; fail "the machine has stopped"; }
		sleep 0.02
	done
	fail "$1"
}
: > "$work/confirmed"
rounds=${2:-3}
for round in $(seq 0 "$rounds"); do
	: > "$work/log"
	start "$round"
	wait_for 'STORED END' 1
	tr -d '\r' < "$work/log" | sed -n '/STORED BEGIN/,/STORED END/p' | awk '/^10\./ {print $1, $2}' | sort > "$work/stored"
	lost=$(sort "$work/confirmed" | comm -23 - "$work/stored" | wc -l)
	echo "after $round power cuts: $(wc -l < "$work/confirmed") confirmed, $(wc -l < "$work/stored") stored, $lost lost"
	[ "$lost" = 0 ] || fail "confirmed leases were lost"
	wait_for 'LATER .* END' 1
	grep -q "LATER $(wc -l < "$work/stored") END" "$work/log" || fail "leases were lost with another clock"
	if [ "$round" = "$rounds" ]; then kill -9 $qemu; break; fi
	# Somewhere in the middle, another place each time.
	wait_for CONFIRMED $((10 + $(od -An -N1 -tu1 /dev/urandom) * 2 / 3))
	kill -9 $qemu; wait $qemu 2> /dev/null || true
	grep -q 'ALL CONFIRMED' "$work/log" && echo "note: this time, all devices already had an address"
	# The last line can be cut.
	tr -d '\r' < "$work/log" | awk '$1 == "CONFIRMED" && NF == 3 && length($3) == 17 {print $2, $3}' >> "$work/confirmed"
done
echo "power cut: everything as expected"

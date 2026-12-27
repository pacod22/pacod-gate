# 0042: The file with leases

27 December 2026. Accepted. **Needs a human review**: the system calls for renaming that `Calls::Dhcp` in `crates/sys/src/sandbox.rs` now permits.

## Decision

1. `dhcp/leases` has one line for each lease: a checksum (CRC-32), address, MAC address, identifier, when it was written, until when it counts, and the name. A later line about the same address replaces an earlier one. New lines are added at the end.
2. A device hears of its lease only after the line is on the disk. All leases that have come together meanwhile are written at once, so many new devices need few writes. If writing fails, there is no answer: the device asks again, and a new file is tried after 2 seconds. `status` and the receivers of alerts say why devices get no addresses.
3. An offer is not written: it promises nothing yet.
4. A line that is cut or changed does not count. An unfinished last line is normal after a power failure. Other damage is reported, and the old file is kept once as `leases.damaged`.
5. At the start, and when the file has more than 1 MB of which three quarters are old, a new file takes its place in one step. A lease that is over stays known for 30 days, so the device gets the same address again.
6. 1 MB is reserved on the disk and given up when it is full.
7. The process has a clock of its own that begins with the time of the system, but never before the last line of the file. If the clock of the system is changed by more than 5 seconds, all leases move with it and last as long as before. So a small computer that learns the time only from the network neither ends all leases nor makes them endless.
8. Leases are in no file by interface: a network card that gets another name keeps them. So a fixed address can be there only once in the configuration.
9. A backup contains the leases. `control` may not write in the directory of the DHCP process. It puts them into `versions/leases`, from where the DHCP process takes what it does not know better.

## Tests

- `packaging/tests/power-cut.sh` starts a virtual machine, switches it off while devices get addresses, and starts it again, with a wrong clock each time. No confirmed lease was lost in 5 power cuts with 455 leases. With a program that does not wait for the disk, the same test finds 140 lost ones after the first power cut.
- `packaging/tests/dhcp.sh`: an end without warning, a backup on a machine without leases, a place that cannot be written, and a full disk.

## Deviations from PLAN.md

None.

## Limits

- A disk that says that it has written something, but has not, can lose leases. Before an address is given to another device, the network is asked (0041).
- A lease of a backup counts only on a machine in the same network.

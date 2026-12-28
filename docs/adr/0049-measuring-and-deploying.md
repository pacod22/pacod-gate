# 0049: Measurements, endurance test and Docker Compose

28 December 2026. Accepted for work packages 0.2, 9.2 and 9.4, and for the deployment with Compose.

## Measurements (0.2)

`cargo xtask bench <phase>` exists for two phases: 4 (all targets for DNS) and 8 (delay and memory of the URL gateway). It runs a Linux program in a container without a network, compares each value with its limit and writes `bench/results/<phase>.json`. A value outside of its limit is an error.

- The list is made up, with as many names as the real one of PLAN.md. So everybody measures the same, and nothing has to be downloaded.
- Other gates are not automatic: throughput with and without the functions of phase 5 needs two programs, and phase 6 is measured by hand (`bench/README.md`).
- The limits are still those of PLAN.md, except for the program size ([0032](0032-program-size.md)). The target device will replace them.
- It is not part of CI, as PLAN.md says: shared machines are too uneven.

## Endurance (9.2)

`packaging/tests/endurance.py` asks all the time, and every half minute something goes wrong: the upstream server is away, `control` or `dns` is killed, the disk is full, the policy changes. For the gate, it has to run for 30 days.

- **A wrong clock is not part of it.** All containers of a machine share one clock, and changing it would disturb others. The tests for DNSSEC and certificates use clocks of their own.
- Power cuts have their own test (`power-cut.sh`), in a virtual machine.

## Docker Compose

- `packaging/container/compose.yaml` stays the only definition of the services, and is part of a release. `compose.yaml` in the root includes it and adds `source.yaml`, which builds the image from the repository. So it works before the first release too.
- The compiler comes from rustup, in the version of `rust-toolchain.toml`; there is no official image with it. A test compares both versions.
- `make try` uses a network of its own and ports that only the computer itself reaches. The API refuses requests for another port than its own, so the port is the same inside and outside.
- The `Makefile` only shortens commands. CI and tests do not depend on it, apart from the job that tests it.
- Files with secrets come from a directory that is named in `PACOD_GATE_ETC`. Without it, `/etc/pacod-gate` is an empty volume, so nothing on the machine is touched.

## What the first runs of CI have changed

- **Tests on Linux use the musl target**, as a release does. The sandbox of `control` starts only its own program. If that is linked dynamically, it also needs the loader of the system, and its helpers for alerts and single sign-on cannot start. More rights only for tests would be wrong.
- Compose 2.38, which is on many machines, does not find a build service that has a profile. It has none now, and no container instead.
- CI shows the place in the source where fuzzing has found something, but not the input, because the repository is public.
- **Fuzzing at night takes one hour for each target, five targets at once**, so about four hours together. PLAN.md wants all night. At first it was five hours for each of the 20 targets, all at once, which could take all jobs that the account may run at the same time. What a night has found out is kept for the next one, so the time adds up.
- The repository on GitHub uses SHA-256 for its objects. The first 52 commits were made with SHA-1 and converted before the first push, with the same content, authors and dates.

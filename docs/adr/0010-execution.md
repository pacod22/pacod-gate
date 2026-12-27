# 0010: All phases without a stop

27 December 2026. Accepted.

## Decision

On request of the project owner, the phases are implemented one after another without waiting for approval after each work package. Crates named in PLAN.md count as approved. This replaces the stops in PLAN.md, CLAUDE.md and the phase skill.

## Consequence

Gates are not weakened. A gate that needs the target device, real clients, elapsed time or an independent review stays open and is reported as open. Code in sys, sandbox, login, gateway and certificate authority still needs a human review before release.

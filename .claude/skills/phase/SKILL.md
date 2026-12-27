---
name: phase
description: Implement one work package from PLAN.md and measure it
argument-hint: "[work package, for example 2.3]"
disable-model-invocation: true
---
Implement work package $ARGUMENTS from PLAN.md.
1. Read the work package, its phase gate and the rules in CLAUDE.md. Check that the phases it needs have passed their gates.
2. Write the tests for the "done when" column first and show that they fail.
3. Implement the smallest solution that passes them.
4. Run `cargo xtask check`. For the last package of a phase, also run `cargo xtask bench` for the phase.
5. Report a table: requirement, measured value, passed or failed. Stop there and wait for approval.

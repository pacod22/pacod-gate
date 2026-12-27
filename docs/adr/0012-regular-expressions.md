# 0012: Regular expressions

27 December 2026. Accepted.

## Decision

1. PLAN.md says that the automaton runs "only after the table misses". Its order of decisions puts own rules before lists. The order wins: after the table lookup, the automaton runs unless an own allow rule for the name has already decided. Otherwise an allowing expression could never open a listed name.
2. The automaton computes its states when a name first needs them, in at most 1 MB for each thread (`regex-automata`, module `hybrid`). With all states computed in advance, 50 common expressions took 2.7 s to compile and 300 needed more than 3 MB.
3. Back-references (`\1`) are refused with a message, as approximate matching is. Pi-hole documents both. No engine with linear time can do them, and PLAN.md requires linear time.

## Consequence

Expressions cost about 0.2 µs (16 expressions) to 0.7 µs (300) per name on a development machine; without expressions nothing. New states allocate memory until the block has its size, so "no allocation per query" holds for names of a kind that was seen before. An import from Pi-hole must report expressions with back-references.

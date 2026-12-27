# 0008: CI, signing and reproducible builds

27 December 2026. Accepted.

## Decision

GitHub Actions in the public repository pacod22/pacod-gate. Each architecture is built and tested on a runner of its own kind. A push to main signs both programs with GitHub artifact attestations and verifies them in the same job. Every program is built twice in different directories and must have the same bytes.

## Consequence

There is no signing key to protect or lose. Signatures, with repository and workflow name, stand permanently in a public transparency log.

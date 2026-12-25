# Security Policy

## Scope

`HelmCodeCert` (`helm-codecert`, `#95`) is a defensive formal verification and
bug-reintroduction benchmark suite targeting already-patched 2026 security
advisories and supply-chain invariants in `helm/helm` pinned read-only at
release tag `v4.3.3` (commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`,
`Apache-2.0`).

All eight historical advisory cases (`H01`–`H08`), two structural mutants
(`M01`–`M02`), and four disjoint Harbor 1.3 seeds (`S1`–`S4`) target publicly
disclosed, upstream-remediated vulnerabilities or defensive invariants already
enforced in `helm/helm v4.3.3`. This repository contains zero live exploit
payloads, zero crash/DoS generators against third-party systems, and zero
unpatched zero-day disclosures (`status: "CLEAR_PUBLIC_PATCHED_UPSTREAM"`,
`auto_embargo_latched: false`).

## Reporting Upstream `helm` Vulnerabilities

The Helm project maintains a common security reporting process and policy at:

- **Upstream Security Policy:** https://github.com/helm/community/blob/master/SECURITY.md
- **Upstream Security Advisories:** https://github.com/helm/helm/security
- **Upstream Repository:** https://github.com/helm/helm

Do **not** open a public GitHub issue or public pull request for an unpatched
upstream Helm vulnerability.

## Reporting Issues in This Verification Suite

For issues in the Lean 4 specifications, proofs, Pure-Go (`CGO_ENABLED=0`)
parity harnesses, or audit scripts in this repository, please contact Jordan D.
Endres via https://jordanendres.com or open an issue on this repository once
published.

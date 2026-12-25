# H05 (GHSA-pc4m-vgvp-h97q)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/cmd/dependency_build.go`
- **Revert Patch:** `patches/H05.diff` (LF SHA-256: `c0ceac05f8164ce358937b210d19a841073229defda5a10f1a0cc93c4c6ab3bd`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H05.h05_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H05/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H05_DEP_BUILD_VERIFY_WARN_ONLY`

Revert VerifyAlways to warn-only VerifyIfPossible in newDependencyBuildCmd (pkg/cmd/dependency_build.go:85), allowing `helm dependency build --verify` to succeed with missing dependency .prov files.

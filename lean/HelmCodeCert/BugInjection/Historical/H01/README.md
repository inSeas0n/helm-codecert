# H01 (CVE-2026-35205)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `internal/plugin/installer/installer.go`, `pkg/cmd/plugin_install.go`
- **Revert Patch:** `patches/H01.diff` (LF SHA-256: `0d5cee4b4ac59a5b92da53199d064cb403a7842e4b154ff35e864ac6dddaff14`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H01.h01_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H01/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H01_PLUGIN_PROV_FAIL_OPEN`

Revert fail-closed missing .prov check in installer.InstallWithOptions (internal/plugin/installer/installer.go:100), allowing unsigned plugin installation under --verify.

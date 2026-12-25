# H06 (GHSA-57p9-mwjh-ccg7)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/chart/loader/archive/budget.go`, `pkg/chart/v2/loader/load.go`
- **Revert Patch:** `patches/H06.diff` (LF SHA-256: `6346a0c02df04391fe95f6285836acea9adbce7ac3b7e3c6dc2795cf6c87b553`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H06.h06_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H06/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H06_ARCHIVE_ENTRY_OR_DEPTH_DOS`

Revert tar entry-count cap in BudgetedReader.countTarEntry (pkg/chart/loader/archive/budget.go:51) and subchart recursion depth ceiling in loadFiles (pkg/chart/v2/loader/load.go:92).

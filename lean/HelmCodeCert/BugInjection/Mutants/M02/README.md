# M02 (HELM-MUTANT-M02-SUBCHART-BUDGET-RESET)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/chart/v2/loader/load.go`
- **Revert Patch:** `patches/M02.diff` (LF SHA-256: `4f2a015cf1f246d97b68aa5caf5ae0428b9fcf78bac3a081c8e0d7e6721493cc`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Mutants.M02.m02_mutated_violates_spec` (`lean/HelmCodeCert/BugInjection/Mutants/M02/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_M02_SUBCHART_BUDGET_RESET_BYPASS`

Mutate nested subchart loadArchive call (pkg/chart/v2/loader/load.go:206) to reset BudgetedReader at depth >= 2, bypassing cumulative MaxDecompressedChartSize enforcement.

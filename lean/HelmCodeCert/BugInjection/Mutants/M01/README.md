# M01 (HELM-MUTANT-M01-EMPTY-DIGEST-CACHE-LOOKUP)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/downloader/chart_downloader.go`
- **Revert Patch:** `patches/M01.diff` (LF SHA-256: `7ff49004da7f79708ddc57bb0e45b736928e56cee66a5008d4ef147aaa94ba7b`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Mutants.M01.m01_mutated_violates_spec` (`lean/HelmCodeCert/BugInjection/Mutants/M01/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_M01_EMPTY_DIGEST_CACHE_COLLISION`

Mutate len(digest) > 0 cache-lookup guard in ChartDownloader.DownloadToCache (pkg/downloader/chart_downloader.go:244,252-258) to allow empty digests to collide on the all-zero [32]byte{} cache key.

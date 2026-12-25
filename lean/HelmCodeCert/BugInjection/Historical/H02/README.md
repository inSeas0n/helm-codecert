# H02 (GHSA-7jrj-346p-74mh)

- **Upstream:** `https://github.com/helm/helm` (`v4.3.3`, commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`)
- **Target Files:** `pkg/downloader/chart_downloader.go`
- **Revert Patch:** `patches/H02.diff` (LF SHA-256: `00bb2b2dfe7e9f943a569627e4749de78851bebee6ea8fad6271b277782d1f6c`)
- **Lean Disproof:** `HelmCodeCert.BugInjection.Historical.H02.h02_reverted_violates_spec` (`lean/HelmCodeCert/BugInjection/Historical/H02/Disproof.lean`)
- **Canonical Witness Token:** `WITNESS_H02_CACHE_DIGEST_POISONING`

Revert local SHA-256 verification in ChartDownloader.DownloadToCache (pkg/downloader/chart_downloader.go:272-284), allowing a malicious repository index to poison the shared content cache under an arbitrary digest.

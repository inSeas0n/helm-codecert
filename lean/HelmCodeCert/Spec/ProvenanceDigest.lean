/-
  HelmCodeCert — Pillar P1 Tier-2 Model: Plugin Provenance & Chart Content Cache Digest
  Targets:
    - H01 (`CVE-2026-35205` / `GHSA-q5jf-9vfq-h4h7`): `internal/plugin/installer/installer.go`
    - H02 (`GHSA-7jrj-346p-74mh`): `pkg/downloader/chart_downloader.go` (`DownloadToCache`)
    - M01 (Structural Mutant): `pkg/downloader/chart_downloader.go` empty/malformed digest guard
  Consumes: `ConstellationCore.CryptoPrim`, `ConstellationCore.WireJson`.
-/
import HelmCodeCert.Spec.SecuritySpec

namespace HelmCodeCert.Spec

open ConstellationCore.CryptoPrim
open ConstellationCore.WireJson

/-- H01 (`internal/plugin/installer/installer.go:87-117`): `InstallWithOptions` decision model.
    When `verifyReq = true`, requires non-empty `.prov`, valid PGP signature, and exact SHA-256 digest. -/
def helmPluginInstallOk (verifyReq provPresent sigValid : Bool)
    (archiveBytes : List Nat) (provDigest : Digest256) : Bool :=
  match verifyReq with
  | false => true
  | true => provPresent && sigValid && digestEq (sha256Bytes archiveBytes) provDigest

/-- Result of `ChartDownloader.DownloadToCache` (`pkg/downloader/chart_downloader.go:272-284`). -/
structure HelmCachePutOutcome where
  cacheKey : Digest256
  cachedOk : Bool

/-- H02 (`pkg/downloader/chart_downloader.go:272-284`): locally recompute `sha256Bytes payload`,
    fail closed on mismatch when the repository index advertised a digest, and key cache by actual SHA-256. -/
def helmCachePutCheck (payload : List Nat) (hasRepoDigest : Bool)
    (repoDigest : Digest256) : HelmCachePutOutcome :=
  match hasRepoDigest with
  | false => { cacheKey := sha256Bytes payload, cachedOk := true }
  | true =>
    if digestEq (sha256Bytes payload) repoDigest then
      { cacheKey := sha256Bytes payload, cachedOk := true }
    else
      { cacheKey := sha256Bytes payload, cachedOk := false }

/-- Canonical hex digest string of a chart payload via `ConstellationCore.WireJson.sha256Hex`. -/
def helmChartDigestHex (payload : List Nat) : String :=
  sha256Hex payload

/-- Canonical hex key of a `HelmCachePutOutcome` via `ConstellationCore.WireJson.digest256ToHex`. -/
def helmCacheKeyHex (out : HelmCachePutOutcome) : String :=
  digest256ToHex out.cacheKey

/-- M01 (`pkg/downloader/chart_downloader.go:244,252-258`): whether `DownloadToCache` may consult
    `c.Cache.Get(digest32, CacheChart)` prior to downloading (strictly requires 32-byte digest). -/
def helmCacheShouldLookup (digestLen : Nat) : Bool :=
  decide (digestLen = 32)

/-- M01: full digest-length validator matching `chart_downloader.go:244,252-258`:
    empty digest (`hasDigest = false, digestLen = 0`) skips cache lookup and downloads fresh;
    non-empty digest must decode to exactly 32 bytes. -/
def helmCacheDigestLenValid (hasDigest : Bool) (digestLen : Nat) : Bool :=
  match hasDigest with
  | false => decide (digestLen = 0)
  | true => decide (digestLen = 32)

end HelmCodeCert.Spec

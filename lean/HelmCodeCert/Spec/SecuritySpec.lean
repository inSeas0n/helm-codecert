/-
  HelmCodeCert — Tier-1 Security Specifications (`<= 5.0%` project-owned LOC, Vendor/ excluded)
  Target: `helm/helm v4.3.3` (commit `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, Apache-2.0)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle

namespace HelmCodeCert.Spec

/-- HM01 (`CVE-2026-35205` / `GHSA-q5jf-9vfq-h4h7`): Plugin installation with `--verify` fails closed
    unless provenance data is present, signature verifies, and SHA-256 archive digest matches. -/
def PluginProvSafe (verifyReq provPresent sigValid : Bool)
    (archiveBytes : List Nat) (provDigest : ConstellationCore.CryptoPrim.Digest256)
    (installed : Bool) : Prop :=
  installed = true →
    verifyReq = false ∨
      (provPresent = true ∧ sigValid = true ∧
        ConstellationCore.CryptoPrim.sha256Bytes archiveBytes = provDigest)

/-- HM02 (`GHSA-7jrj-346p-74mh`): Chart content cache keys every stored chart by locally computed
    SHA-256 and rejects any repository-advertised digest mismatch before caching. -/
def CacheDigestSafe (payload : List Nat) (hasRepoDigest : Bool)
    (repoDigest cacheKey : ConstellationCore.CryptoPrim.Digest256) (cachedOk : Bool) : Prop :=
  cachedOk = true →
    cacheKey = ConstellationCore.CryptoPrim.sha256Bytes payload ∧
    (hasRepoDigest = true → repoDigest = ConstellationCore.CryptoPrim.sha256Bytes payload)

/-- HM03 (`CVE-2026-35204` + `CVE-2026-35206`): Plugin version and `Chart.yaml` extraction names
    reject empty strings, `.` / `..` dot-segments, path separators, NUL bytes, and traversal. -/
def PathJailSafe (seg : List Nat) (accepted : Bool) : Prop :=
  accepted = true →
    seg ≠ [] ∧ seg ≠ [46] ∧ seg ≠ [46, 46] ∧
    ConstellationCore.ByteSec.pathNormalizedSafe seg = true ∧
    (∀ b, b ∈ seg → b ≠ 47 ∧ b ≠ 92)

/-- HM04 (`GHSA-qjw6-785x-f32h`): OCI CLI credentials are transmitted only when `--pass-credentials-all`
    is explicitly enabled or the target registry host exactly matches the non-empty scoped host. -/
def OciCredScopeSafe (scopedHost targetHost : List Nat) (passAll credsSent : Bool) : Prop :=
  credsSent = true → passAll = true ∨ (scopedHost ≠ [] ∧ targetHost = scopedHost)

/-- HM05 (`GHSA-pc4m-vgvp-h97q`): `helm dependency build --verify` fails closed whenever any
    dependency provenance file is missing or fails verification. -/
def DepVerifySafe (verifyFlag provPresent sigValid buildOk : Bool) : Prop :=
  buildOk = true → verifyFlag = false ∨ (provPresent = true ∧ sigValid = true)

/-- HM06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): Chart archive loading enforces hard
    entry-count, subchart recursion depth, and cumulative decompressed byte ceilings. -/
def ArchiveBudgetSafe (entries maxEntries depth maxDepth totalBytes maxBytes : Nat)
    (loaded : Bool) : Prop :=
  loaded = true → entries ≤ maxEntries ∧ depth ≤ maxDepth ∧ totalBytes ≤ maxBytes

/-- HM07 (`GHSA-93vf-7wpc-3qjq`): JSON Schema `$ref` validation denies external `http:`/`https:`/`file:`
    and any non-local/non-`urn:` schemes (zero SSRF / local file read, case-insensitive). -/
def SchemaRefSafe (lowerRefBytes : List Nat) (refFetched accepted : Bool) : Prop :=
  ((ConstellationCore.ByteSec.isPrefixOf [104, 116, 116, 112, 58] lowerRefBytes = true ∨
    ConstellationCore.ByteSec.isPrefixOf [104, 116, 116, 112, 115, 58] lowerRefBytes = true ∨
    ConstellationCore.ByteSec.isPrefixOf [102, 105, 108, 101, 58] lowerRefBytes = true ∨
    (lowerRefBytes ≠ [] ∧
     ConstellationCore.ByteSec.isPrefixOf [35, 47] lowerRefBytes = false ∧
     ConstellationCore.ByteSec.isPrefixOf [117, 114, 110, 58] lowerRefBytes = false)) →
      refFetched = false ∧ accepted = false) ∧
  (accepted = true → refFetched = false)

/-- HM08 (`GHSA-2hw7-vh8c-mm54`): Repository HTTP getter caps response bodies at `maxRespBytes`. -/
def HttpRespBoundSafe (respBytes maxRespBytes : Nat) (accepted : Bool) : Prop :=
  accepted = true → maxRespBytes > 0 → respBytes ≤ maxRespBytes

/-- M01: Chart content cache lookup never uses an empty or non-32-byte digest key. -/
def CacheZeroDigestSafe (digestLen : Nat) (cacheLookupUsed : Bool) : Prop :=
  cacheLookupUsed = true → digestLen = 32

/-- M02: Multi-level subchart archive loading accumulates decompressed bytes across all nesting depths. -/
def CumulativeBudgetSafe (parentBytes sub1Bytes sub2Bytes maxBytes : Nat) (loaded : Bool) : Prop :=
  loaded = true → parentBytes + sub1Bytes + sub2Bytes ≤ maxBytes

/-- HM10: Anti-Goodhart Dual-TCB dominance (`<= 5.0%` project-owned ex-vendor implies `<= 5.0%` full-repo). -/
def DualTcbAntiGoodhartSafe (tier1Owned ownedTotal vendorLoc : Nat) : Prop :=
  tier1Owned * 20 ≤ ownedTotal → tier1Owned * 20 ≤ ownedTotal + vendorLoc

end HelmCodeCert.Spec

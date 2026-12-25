/-
  HelmCodeCert — Pillar P5 Proofs: End-to-End Compositional Safety (`HM09`),
  Anti-Goodhart Dual-TCB Dominance (`HM10`), `CertComb` Aggregation, and
  `PairwiseWitness` Separation across all 10 targets (`H01`-`H08`, `M01`-`M02`).
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import HelmCodeCert.Proofs.ProvenanceDigestProofs
import HelmCodeCert.Proofs.PathAndOciScopeProofs
import HelmCodeCert.Proofs.DependencyArchiveBudgetProofs
import HelmCodeCert.Proofs.SchemaAndHttpBoundsProofs

namespace HelmCodeCert.Proofs

open HelmCodeCert.Spec
open ConstellationCore.CryptoPrim
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness

/-- `ConstellationCore v1.7.0` raw vendored line count (`5,968` LOC, excluded from Tier-1 `<= 5.0%`). -/
def HELM_CONSTELLATION_CORE_V170_LOC : Nat := 5968

/-- HM09: End-to-end universally quantified master supply-chain safety theorem composing all 10
    verified `helm/helm v4.3.3` invariants (`H01`-`H08` historical advisories + `M01`-`M02` mutants)
    plus operational `ConstellationCore.BugCert.obsSys` reachability for `H04`, `H05`, and `H06`. -/
theorem hm09_helm_v433_master_security_safe
    (verifyReq provPresent sigValid : Bool) (archiveBytes : List Nat) (provDigest : Digest256)
    (payload : List Nat) (hasRepoDigest : Bool) (repoDigest : Digest256)
    (chartName pluginVer : List Nat)
    (scopedHost targetHost : List Nat) (passAll : Bool)
    (stOci : ObsState HelmOciCoreState) (hOci : Reachable (helmOciCleanSys scopedHost passAll) stOci)
    (depVerify depProv depSig : Bool)
    (stDep : ObsState HelmDepCoreState) (hDep : Reachable (helmDepCleanSys depVerify) stDep)
    (entries maxEntries depth maxDepth totalBytes maxBytes : Nat)
    (stArc : ObsState HelmArchiveCoreState)
    (hArc : Reachable (helmArchiveCleanSys maxEntries maxDepth maxBytes) stArc)
    (refBytes : List Nat) (valuesMatch : Bool)
    (respBytes maxRespBytes : Nat)
    (digestLen : Nat)
    (parentBytes sub1Bytes sub2Bytes cumMaxBytes : Nat) :
    PluginProvSafe verifyReq provPresent sigValid archiveBytes provDigest
      (helmPluginInstallOk verifyReq provPresent sigValid archiveBytes provDigest) ∧
    CacheDigestSafe payload hasRepoDigest repoDigest
      (helmCachePutCheck payload hasRepoDigest repoDigest).cacheKey
      (helmCachePutCheck payload hasRepoDigest repoDigest).cachedOk ∧
    PathJailSafe chartName (helmChartExpandNameValid chartName) ∧
    PathJailSafe pluginVer (helmPluginVersionValid pluginVer) ∧
    OciCredScopeSafe scopedHost targetHost passAll (helmOciSendCreds scopedHost targetHost passAll) ∧
    noViolation stOci ∧
    DepVerifySafe depVerify depProv depSig (helmDepBuildOk depVerify depProv depSig) ∧
    noViolation stDep ∧
    ArchiveBudgetSafe entries maxEntries depth maxDepth totalBytes maxBytes
      (helmArchiveBudgetOk entries maxEntries depth maxDepth totalBytes maxBytes) ∧
    noViolation stArc ∧
    SchemaRefSafe (helmLowerAsciiBytes refBytes)
      (helmEvalSchemaRef refBytes valuesMatch).refFetched
      (helmEvalSchemaRef refBytes valuesMatch).accepted ∧
    HttpRespBoundSafe respBytes maxRespBytes (helmHttpRespAccept respBytes maxRespBytes) ∧
    CacheZeroDigestSafe digestLen (helmCacheShouldLookup digestLen) ∧
    CumulativeBudgetSafe parentBytes sub1Bytes sub2Bytes cumMaxBytes
      (helmCumulativeSubchartOk parentBytes sub1Bytes sub2Bytes cumMaxBytes) :=
  ⟨h01_pluginInstallOk_sound verifyReq provPresent sigValid archiveBytes provDigest,
   h02_cachePutCheck_sound payload hasRepoDigest repoDigest,
   h03_chartExpandNameValid_sound chartName,
   h03_pluginVersionValid_sound pluginVer,
   h04_ociSendCreds_sound scopedHost targetHost passAll,
   h04_ociCleanSys_all_reachable_safe scopedHost passAll stOci hOci,
   h05_depBuildOk_sound depVerify depProv depSig,
   h05_depCleanSys_all_reachable_safe depVerify stDep hDep,
   h06_archiveBudgetOk_sound entries maxEntries depth maxDepth totalBytes maxBytes,
   h06_archiveCleanSys_all_reachable_safe maxEntries maxDepth maxBytes stArc hArc,
   h07_evalSchemaRef_sound refBytes valuesMatch,
   h08_httpRespAccept_sound respBytes maxRespBytes,
   m01_cacheShouldLookup_sound digestLen,
   m02_cumulativeSubchartOk_sound parentBytes sub1Bytes sub2Bytes cumMaxBytes⟩

/-- HM09 `CertComb` bridge: if every slot verdict in a campaign check list passes `checkAll`,
    every individual slot verdict is `true`. -/
theorem hm09_certComb_slots_sound (verdicts : List Bool)
    (h : checkAll (fun b => b) verdicts = true) :
    ∀ b, b ∈ verdicts → b = true :=
  checkAll_sound (fun b => b) verdicts h

/-- HM10: Anti-Goodhart Dual-TCB dominance theorem (0 axioms):
    enforcing `Tier-1 <= 5.0%` over the project-owned denominator (`20 * tier1 ≤ ownedTotal`)
    automatically implies `Tier-1 <= 5.0%` over the 5-strata repo sum (`ownedTotal + vendorLoc`),
    while preventing `vendorLoc` from masking a project-owned Tier-1 breach. -/
theorem hm10_anti_goodhart_dual_tcb_dominance (tier1Owned ownedTotal vendorLoc : Nat) :
    DualTcbAntiGoodhartSafe tier1Owned ownedTotal vendorLoc := by
  intro howned
  exact Nat.le_trans howned (Nat.le_add_right ownedTotal vendorLoc)

/-- HM10 specialization to minted `ConstellationCore v1.7.0` (`vendorLoc = 5,968`). -/
theorem hm10_anti_goodhart_v170_vendor_5968 (tier1Owned ownedTotal : Nat)
    (howned : tier1Owned * 20 ≤ ownedTotal) :
    tier1Owned * 20 ≤ ownedTotal + HELM_CONSTELLATION_CORE_V170_LOC :=
  hm10_anti_goodhart_dual_tcb_dominance tier1Owned ownedTotal HELM_CONSTELLATION_CORE_V170_LOC howned

/-- HM10 anti-Goodhart non-vacuity witness: vendor-padding (`5,968` LOC) would mask a `6.67%`
    project-owned Tier-1 violation (`200 / 3,000`) if vendor were not excluded from the denominator. -/
theorem hm10_anti_goodhart_gaming_detected :
    ¬ (200 * 20 ≤ 3000) ∧ (200 * 20 ≤ 3000 + HELM_CONSTELLATION_CORE_V170_LOC) := by
  refine ⟨?_, ?_⟩
  · intro h
    have hf : decide (200 * 20 ≤ 3000) = true := decide_eq_true h
    exact Bool.noConfusion hf
  · exact of_decide_eq_true (rfl : decide (200 * 20 ≤ 3000 + HELM_CONSTELLATION_CORE_V170_LOC) = true)

/-- Canonical witness ID tags for the 10 disjoint targets (`H01`-`H08` = `1..8`, `M01`-`M02` = `9..10`). -/
def helmWitnessTags : List Nat := [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

/-- `PairwiseWitness` separation certificate: all 10 adversarial witness tags are pairwise distinct
    for every index pair `i < j < 10`, proved directly via `ConstellationCore.PairwiseWitness.checkAllNatPairs_sound`. -/
theorem helm_witness_tags_pairwise_distinct :
    ∀ (i j : Nat) (hi : i < helmWitnessTags.length) (hj : j < helmWitnessTags.length),
      i < j → helmWitnessTags[i] ≠ helmWitnessTags[j] := by
  have hall := checkAllNatPairs_sound (fun x y => !decide (x = y)) helmWitnessTags rfl
  intro i j hi hj hij heq
  have hne := hall i j hi hj hij
  rw [heq] at hne
  have ht : decide (helmWitnessTags[j] = helmWitnessTags[j]) = true := decide_eq_true rfl
  rw [ht] at hne
  exact Bool.noConfusion hne

end HelmCodeCert.Proofs

/-
  HelmCodeCert — Pillar P3 Proofs: Dependency Verify (`H05`), Archive Budgets (`H06`), Subchart Cumulative (`M02`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import HelmCodeCert.Spec.DependencyArchiveBudget

namespace HelmCodeCert.Proofs

open HelmCodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CertComb

/-- H05 (`GHSA-pc4m-vgvp-h97q`): Universal soundness of `helmDepBuildOk` against Tier-1 `DepVerifySafe`. -/
theorem h05_depBuildOk_sound (verifyFlag provPresent sigValid : Bool) :
    DepVerifySafe verifyFlag provPresent sigValid (helmDepBuildOk verifyFlag provPresent sigValid) := by
  intro hok
  unfold helmDepBuildOk at hok
  cases verifyFlag with
  | false => exact Or.inl rfl
  | true => exact Or.inr ⟨bool_and_left hok, bool_and_right hok⟩

/-- H05 boundary: missing dependency `.prov` fails closed when `--verify` is enabled. -/
theorem h05_depBuildOk_rejects_missing_prov (sigValid : Bool) :
    helmDepBuildOk true false sigValid = false := rfl

/-- H05 boundary: invalid dependency signature fails closed when `--verify` is enabled. -/
theorem h05_depBuildOk_rejects_invalid_sig (provPresent : Bool) :
    helmDepBuildOk true provPresent false = false := by
  unfold helmDepBuildOk
  cases provPresent <;> rfl

/-- H05 operational reachability safety via `ConstellationCore.BugCert.obsSys_clean_safe`:
    no reachable dependency-build state ever accepts an unverified dependency under `--verify`. -/
theorem h05_depCleanSys_all_reachable_safe (verifyFlag : Bool) :
    ∀ st, Reachable (helmDepCleanSys verifyFlag) st → noViolation st := by
  refine obsSys_clean_safe ?_ ?_
  · intro s hinit
    unfold helmDepViol
    rw [hinit.2.2]
    rfl
  · intro s s' hstep
    cases hstep with
    | intro provPresent h1 =>
      cases h1 with
      | intro sigValid hrel =>
        unfold helmDepViol
        rw [hrel.1, hrel.2.1, hrel.2.2.1, hrel.2.2.2.1]
        unfold helmDepBuildOk
        cases s.verifyFlag with
        | false => rfl
        | true =>
          cases provPresent <;> cases sigValid <;> rfl

/-- H06 (`GHSA-57p9-mwjh-ccg7` + `GHSA-h9jf-x595-f46h`): Universal soundness of `helmArchiveBudgetOk`. -/
theorem h06_archiveBudgetOk_sound
    (entries maxEntries depth maxDepth totalBytes maxBytes : Nat) :
    ArchiveBudgetSafe entries maxEntries depth maxDepth totalBytes maxBytes
      (helmArchiveBudgetOk entries maxEntries depth maxDepth totalBytes maxBytes) := by
  intro hok
  unfold helmArchiveBudgetOk at hok
  have hed := bool_and_left hok
  have hbytes : totalBytes ≤ maxBytes := of_decide_eq_true (bool_and_right hok)
  have hentries : entries ≤ maxEntries := of_decide_eq_true (bool_and_left hed)
  have hdepth : depth ≤ maxDepth := of_decide_eq_true (bool_and_right hed)
  exact ⟨hentries, hdepth, hbytes⟩

/-- H06 operational reachability safety via `ConstellationCore.BugCert.obsSys_clean_safe`:
    no reachable archive-loading state ever admits an entry, depth, or byte-budget overflow. -/
theorem h06_archiveCleanSys_all_reachable_safe (maxEntries maxDepth maxBytes : Nat) :
    ∀ st, Reachable (helmArchiveCleanSys maxEntries maxDepth maxBytes) st → noViolation st := by
  refine obsSys_clean_safe ?_ ?_
  · intro s hinit
    unfold helmArchiveViol helmArchiveBudgetOk
    rw [hinit.1, hinit.2.2.1, hinit.2.2.2.2.1, hinit.2.2.2.2.2.2]
    have h0e : decide (0 ≤ s.maxEntries) = true := decide_eq_true (Nat.zero_le _)
    have h0d : decide (0 ≤ s.maxDepth) = true := decide_eq_true (Nat.zero_le _)
    have h0b : decide (0 ≤ s.maxBytes) = true := decide_eq_true (Nat.zero_le _)
    rw [h0e, h0d, h0b]
    rfl
  · intro s s' hstep
    cases hstep with
    | intro d h1 =>
      cases h1 with
      | intro sz hrel =>
        unfold helmArchiveViol
        rw [hrel.2.1, hrel.2.2.1, hrel.2.2.2.1, hrel.2.2.2.2.1, hrel.2.2.2.2.2.1,
            hrel.2.2.2.2.2.2.1, hrel.2.2.2.2.2.2.2]
        cases hok : helmArchiveBudgetOk (s.entries + 1) s.maxEntries d s.maxDepth (s.totalBytes + sz) s.maxBytes with
        | false => rfl
        | true => rfl

/-- H06 exact upstream boundary cliffs (`MaxChartTarEntryCount = 50000`, `MaxChartDependencyDepth = 30`). -/
theorem h06_archiveBudget_exact_upstream_cliffs :
    helmArchiveBudgetOk HELM_MAX_CHART_TAR_ENTRY_COUNT HELM_MAX_CHART_TAR_ENTRY_COUNT
      HELM_MAX_CHART_DEPENDENCY_DEPTH HELM_MAX_CHART_DEPENDENCY_DEPTH
      HELM_MAX_DECOMPRESSED_CHART_SIZE HELM_MAX_DECOMPRESSED_CHART_SIZE = true ∧
    helmArchiveBudgetOk (HELM_MAX_CHART_TAR_ENTRY_COUNT + 1) HELM_MAX_CHART_TAR_ENTRY_COUNT
      0 HELM_MAX_CHART_DEPENDENCY_DEPTH 0 HELM_MAX_DECOMPRESSED_CHART_SIZE = false ∧
    helmArchiveBudgetOk 1 HELM_MAX_CHART_TAR_ENTRY_COUNT
      (HELM_MAX_CHART_DEPENDENCY_DEPTH + 1) HELM_MAX_CHART_DEPENDENCY_DEPTH
      0 HELM_MAX_DECOMPRESSED_CHART_SIZE = false :=
  ⟨rfl, rfl, rfl⟩

/-- M02: Universal soundness of `helmCumulativeSubchartOk` against Tier-1 `CumulativeBudgetSafe`. -/
theorem m02_cumulativeSubchartOk_sound (parentBytes sub1Bytes sub2Bytes maxBytes : Nat) :
    CumulativeBudgetSafe parentBytes sub1Bytes sub2Bytes maxBytes
      (helmCumulativeSubchartOk parentBytes sub1Bytes sub2Bytes maxBytes) := by
  intro hok
  unfold helmCumulativeSubchartOk at hok
  exact of_decide_eq_true (bool_and_right hok)

/-- M02 boundary: 3-level chart where each level is `<= 4096` yet sum `2000 + 2000 + 2000 > 4096` is rejected. -/
theorem m02_cumulativeSubchartOk_rejects_depth2_overflow :
    helmCumulativeSubchartOk 2000 2000 2000 4096 = false := rfl

end HelmCodeCert.Proofs

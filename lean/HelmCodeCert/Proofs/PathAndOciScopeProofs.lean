/-
  HelmCodeCert — Pillar P2 Proofs: Path / Dot-Segment Jail (`H03`) & OCI Credential Scoping (`H04`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import HelmCodeCert.Spec.PathAndOciScope

namespace HelmCodeCert.Proofs

open HelmCodeCert.Spec
open ConstellationCore.ByteSec
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CertComb

/-- Soundness of structural `helmListEq` (0 axioms). -/
theorem helmListEq_sound : ∀ (xs ys : List Nat), helmListEq xs ys = true → xs = ys
  | [], [], _ => rfl
  | [], _ :: _, h => Bool.noConfusion h
  | _ :: _, [], h => Bool.noConfusion h
  | x :: xs, y :: ys, h => by
    unfold helmListEq at h
    have hx : x = y := of_decide_eq_true (bool_and_left h)
    have hxs : xs = ys := helmListEq_sound xs ys (bool_and_right h)
    rw [hx, hxs]

/-- Reflexivity of `helmListEq` (0 axioms). -/
theorem helmListEq_refl : ∀ (xs : List Nat), helmListEq xs xs = true
  | [] => rfl
  | x :: xs => by
    unfold helmListEq
    have hx : decide (x = x) = true := decide_eq_true rfl
    rw [hx, helmListEq_refl xs]
    rfl

private theorem helmHasNoSep_sound :
    ∀ (xs : List Nat), helmHasNoSep xs = true → ∀ b, b ∈ xs → b ≠ 47 ∧ b ≠ 92
  | [], _, _, hmem => nomatch hmem
  | x :: xs, h, b, hmem => by
    unfold helmHasNoSep at h
    have hhead : ((!decide (x = 47)) && (!decide (x = 92))) = true := bool_and_left h
    have htail : helmHasNoSep xs = true := bool_and_right h
    cases hmem with
    | head =>
      have h47 : (!decide (x = 47)) = true := bool_and_left hhead
      have h92 : (!decide (x = 92)) = true := bool_and_right hhead
      refine ⟨?_, ?_⟩
      · intro heq
        rw [heq] at h47
        exact Bool.noConfusion h47
      · intro heq
        rw [heq] at h92
        exact Bool.noConfusion h92
    | tail _ hmem' =>
      exact helmHasNoSep_sound xs htail b hmem'

private theorem helmNonEmpty_ne_nil : ∀ (xs : List Nat), helmNonEmpty xs = true → xs ≠ []
  | [], h => Bool.noConfusion h
  | _ :: _, _ => fun h => by cases h

private theorem helmNotDot_of_false (xs : List Nat) (h : (!helmIsDotOrDotDot xs) = true) :
    xs ≠ [46] ∧ xs ≠ [46, 46] := by
  refine ⟨?_, ?_⟩
  · intro heq
    rw [heq] at h
    exact Bool.noConfusion h
  · intro heq
    rw [heq] at h
    exact Bool.noConfusion h

/-- H03 Clause B (`CVE-2026-35206`): Universal soundness of `helmChartExpandNameValid` against Tier-1 `PathJailSafe`. -/
theorem h03_chartExpandNameValid_sound (name : List Nat) :
    PathJailSafe name (helmChartExpandNameValid name) := by
  intro hok
  unfold helmChartExpandNameValid at hok
  have h123 := bool_and_left hok
  have hsep := bool_and_right hok
  have h12 := bool_and_left h123
  have hnorm := bool_and_right h123
  have hne := helmNonEmpty_ne_nil name (bool_and_left h12)
  have hdots := helmNotDot_of_false name (bool_and_right h12)
  exact ⟨hne, hdots.1, hdots.2, hnorm, helmHasNoSep_sound name hsep⟩

/-- H03 Clause A (`CVE-2026-35204`): Universal soundness of `helmPluginVersionValid` against Tier-1 `PathJailSafe`. -/
theorem h03_pluginVersionValid_sound (ver : List Nat) :
    PathJailSafe ver (helmPluginVersionValid ver) := by
  intro hok
  unfold helmPluginVersionValid at hok
  have h1 := bool_and_left hok
  have h2 := bool_and_left h1
  have h3 := bool_and_left h2
  have h4 := bool_and_left h3
  have hsep := bool_and_right h3
  have h5 := bool_and_left h4
  have hnorm := bool_and_right h4
  have hne := helmNonEmpty_ne_nil ver (bool_and_left h5)
  have hdots := helmNotDot_of_false ver (bool_and_right h5)
  exact ⟨hne, hdots.1, hdots.2, hnorm, helmHasNoSep_sound ver hsep⟩

/-- H03 boundary: `Chart.yaml` name `"."` is rejected (no root-collapse extraction). -/
theorem h03_chartExpandNameValid_rejects_dot :
    helmChartExpandNameValid [46] = false := rfl

/-- H03 boundary: `Chart.yaml` name `".."` is rejected. -/
theorem h03_chartExpandNameValid_rejects_dotdot :
    helmChartExpandNameValid [46, 46] = false := rfl

/-- H03 boundary: plugin metadata version `"../../pwn"` is rejected. -/
theorem h03_pluginVersionValid_rejects_traversal :
    helmPluginVersionValid [46, 46, 47, 46, 46, 47, 112, 119, 110] = false := rfl

/-- H04 (`GHSA-qjw6-785x-f32h`): Universal soundness of `helmOciSendCreds` against Tier-1 `OciCredScopeSafe`. -/
theorem h04_ociSendCreds_sound (scopedHost targetHost : List Nat) (passAll : Bool) :
    OciCredScopeSafe scopedHost targetHost passAll (helmOciSendCreds scopedHost targetHost passAll) := by
  intro hsent
  unfold helmOciSendCreds at hsent
  cases passAll with
  | true => exact Or.inl rfl
  | false =>
    exact Or.inr ⟨helmNonEmpty_ne_nil scopedHost (bool_and_left hsent),
                  helmListEq_sound targetHost scopedHost (bool_and_right hsent)⟩

/-- H04 boundary: empty scoped host never transmits credentials when `passAll = false`. -/
theorem h04_ociSendCreds_blocks_empty_scope (targetHost : List Nat) :
    helmOciSendCreds [] targetHost false = false := rfl

/-- H04 operational reachability safety via `ConstellationCore.BugCert.obsSys_clean_safe`:
    no reachable state in `helmOciCleanSys` ever latches a cross-registry credential leak. -/
theorem h04_ociCleanSys_all_reachable_safe (scopedHost : List Nat) (passAll : Bool) :
    ∀ st, Reachable (helmOciCleanSys scopedHost passAll) st → noViolation st := by
  refine obsSys_clean_safe ?_ ?_
  · intro s hinit
    unfold helmOciViol
    rw [hinit.2.2]
    rfl
  · intro s s' hstep
    cases hstep with
    | intro targetHost hrel =>
      unfold helmOciViol
      rw [hrel.1, hrel.2.1, hrel.2.2.1, hrel.2.2.2]
      unfold helmOciSendCreds
      cases s.passAll with
      | true => rfl
      | false =>
        cases hmatch : (helmNonEmpty s.scopedHost && helmListEq targetHost s.scopedHost) with
        | false => rfl
        | true => rfl

end HelmCodeCert.Proofs

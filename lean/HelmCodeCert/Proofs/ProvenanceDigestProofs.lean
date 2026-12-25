/-
  HelmCodeCert — Pillar P1 Proofs: Plugin Provenance (`H01`), Cache Digest (`H02`), Empty Digest (`M01`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import HelmCodeCert.Spec.ProvenanceDigest

namespace HelmCodeCert.Proofs

open HelmCodeCert.Spec
open ConstellationCore.CryptoPrim
open ConstellationCore.WireJson
open ConstellationCore.CertComb

/-- Soundness of `ConstellationCore.CryptoPrim.digestEq` (0 axioms). -/
theorem helmDigestEq_sound {a b : Digest256} (h : digestEq a b = true) : a = b := by
  cases a with
  | mk a0 a1 a2 a3 a4 a5 a6 a7 =>
    cases b with
    | mk b0 b1 b2 b3 b4 b5 b6 b7 =>
      unfold digestEq at h
      have h0123456 := bool_and_left h
      have h7 : a7 = b7 := Nat.eq_of_beq_eq_true (bool_and_right h)
      have h012345 := bool_and_left h0123456
      have h6 : a6 = b6 := Nat.eq_of_beq_eq_true (bool_and_right h0123456)
      have h01234 := bool_and_left h012345
      have h5 : a5 = b5 := Nat.eq_of_beq_eq_true (bool_and_right h012345)
      have h0123 := bool_and_left h01234
      have h4 : a4 = b4 := Nat.eq_of_beq_eq_true (bool_and_right h01234)
      have h012 := bool_and_left h0123
      have h3 : a3 = b3 := Nat.eq_of_beq_eq_true (bool_and_right h0123)
      have h01 := bool_and_left h012
      have h2 : a2 = b2 := Nat.eq_of_beq_eq_true (bool_and_right h012)
      have h0 : a0 = b0 := Nat.eq_of_beq_eq_true (bool_and_left h01)
      have h1 : a1 = b1 := Nat.eq_of_beq_eq_true (bool_and_right h01)
      rw [h0, h1, h2, h3, h4, h5, h6, h7]

/-- H01 (`CVE-2026-35205`): Universal soundness of `helmPluginInstallOk` against Tier-1 `PluginProvSafe`. -/
theorem h01_pluginInstallOk_sound
    (verifyReq provPresent sigValid : Bool)
    (archiveBytes : List Nat) (provDigest : Digest256) :
    PluginProvSafe verifyReq provPresent sigValid archiveBytes provDigest
      (helmPluginInstallOk verifyReq provPresent sigValid archiveBytes provDigest) := by
  intro hinst
  unfold helmPluginInstallOk at hinst
  cases verifyReq with
  | false => exact Or.inl rfl
  | true =>
    have hps : (provPresent && sigValid) = true := bool_and_left hinst
    have hdig : digestEq (sha256Bytes archiveBytes) provDigest = true := bool_and_right hinst
    exact Or.inr ⟨bool_and_left hps, bool_and_right hps, helmDigestEq_sound hdig⟩

/-- H01 boundary: missing `.prov` (`provPresent = false`) is always rejected when `--verify` is true. -/
theorem h01_pluginInstallOk_rejects_missing_prov
    (sigValid : Bool) (archiveBytes : List Nat) (provDigest : Digest256) :
    helmPluginInstallOk true false sigValid archiveBytes provDigest = false := rfl

/-- H01 boundary: invalid signature (`sigValid = false`) is always rejected when `--verify` is true. -/
theorem h01_pluginInstallOk_rejects_invalid_sig
    (provPresent : Bool) (archiveBytes : List Nat) (provDigest : Digest256) :
    helmPluginInstallOk true provPresent false archiveBytes provDigest = false := by
  unfold helmPluginInstallOk
  cases provPresent <;> rfl

/-- H01 boundary: mismatched SHA-256 digest is always rejected when `--verify` is true. -/
theorem h01_pluginInstallOk_rejects_digest_mismatch
    (provPresent sigValid : Bool) (archiveBytes : List Nat) (provDigest : Digest256)
    (hne : digestEq (sha256Bytes archiveBytes) provDigest = false) :
    helmPluginInstallOk true provPresent sigValid archiveBytes provDigest = false := by
  unfold helmPluginInstallOk
  rw [hne]
  cases provPresent <;> cases sigValid <;> rfl

/-- H02 (`GHSA-7jrj-346p-74mh`): Universal soundness of `helmCachePutCheck` against Tier-1 `CacheDigestSafe`. -/
theorem h02_cachePutCheck_sound
    (payload : List Nat) (hasRepoDigest : Bool) (repoDigest : Digest256) :
    CacheDigestSafe payload hasRepoDigest repoDigest
      (helmCachePutCheck payload hasRepoDigest repoDigest).cacheKey
      (helmCachePutCheck payload hasRepoDigest repoDigest).cachedOk := by
  intro hok
  unfold helmCachePutCheck at hok ⊢
  cases hasRepoDigest with
  | false =>
    refine ⟨rfl, ?_⟩
    intro hcontra
    exact Bool.noConfusion hcontra
  | true =>
    cases hdeq : digestEq (sha256Bytes payload) repoDigest with
    | false =>
      rw [hdeq] at hok
      exact Bool.noConfusion hok
    | true =>
      refine ⟨rfl, ?_⟩
      intro _
      exact (helmDigestEq_sound hdeq).symm

/-- H02 boundary: `helmCachePutCheck` rejects any mismatched repository digest. -/
theorem h02_cachePutCheck_rejects_mismatch
    (payload : List Nat) (repoDigest : Digest256)
    (hne : digestEq (sha256Bytes payload) repoDigest = false) :
    (helmCachePutCheck payload true repoDigest).cachedOk = false := by
  unfold helmCachePutCheck
  rw [hne]
  rfl

/-- H02 WireJson bridge: every chart SHA-256 hex digest is exactly 64 lowercase hexadecimal characters. -/
theorem h02_chartDigestHex_length_64 (payload : List Nat) :
    (sha256HexChars payload).length = 64 :=
  sha256HexChars_length payload

/-- H02 WireJson bridge: every character emitted by `sha256HexChars` is lowercase hex `[0-9a-f]`. -/
theorem h02_chartDigestHex_all_lower_hex (payload : List Nat) :
    allLowerHex (sha256HexChars payload) = true :=
  sha256HexChars_allLowerHex payload

/-- M01: Universal soundness of `helmCacheShouldLookup` against Tier-1 `CacheZeroDigestSafe`. -/
theorem m01_cacheShouldLookup_sound (digestLen : Nat) :
    CacheZeroDigestSafe digestLen (helmCacheShouldLookup digestLen) := by
  intro hlu
  unfold helmCacheShouldLookup at hlu
  exact of_decide_eq_true hlu

/-- M01 boundary: empty digest (`len = 0`) never triggers a cache lookup on zero key. -/
theorem m01_cacheShouldLookup_rejects_empty :
    helmCacheShouldLookup 0 = false := rfl

/-- M01 boundary: truncated non-32-byte digest (`len = 16`) is rejected by `helmCacheDigestLenValid`. -/
theorem m01_cacheDigestLenValid_rejects_truncated :
    helmCacheDigestLenValid true 16 = false := rfl

end HelmCodeCert.Proofs

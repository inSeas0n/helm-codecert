/-
  HelmCodeCert — Pillar P4 Proofs: JSON Schema `$ref` Guard (`H07`) & HTTP Getter Bounds (`H08`)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import HelmCodeCert.Spec.SchemaAndHttpBounds

namespace HelmCodeCert.Proofs

open HelmCodeCert.Spec
open ConstellationCore.ByteSec
open ConstellationCore.CertComb

private theorem helmRefIsAllowedLocalOrUrn_false (xs : List Nat)
    (hne : xs ≠ [])
    (hfrag : isPrefixOf helmPrefixLocalFrag xs = false)
    (hurn : isPrefixOf helmPrefixUrn xs = false) :
    helmRefIsAllowedLocalOrUrn xs = false := by
  cases xs with
  | nil => exact False.elim (hne rfl)
  | cons b rest =>
    unfold helmRefIsAllowedLocalOrUrn
    dsimp only
    rw [hfrag, hurn]
    rfl

private theorem helmRefIsExternal_of_disj (refBytes : List Nat)
    (h : isPrefixOf helmPrefixHttp (helmLowerAsciiBytes refBytes) = true ∨
         isPrefixOf helmPrefixHttps (helmLowerAsciiBytes refBytes) = true ∨
         isPrefixOf helmPrefixFile (helmLowerAsciiBytes refBytes) = true ∨
         (helmLowerAsciiBytes refBytes ≠ [] ∧
          isPrefixOf helmPrefixLocalFrag (helmLowerAsciiBytes refBytes) = false ∧
          isPrefixOf helmPrefixUrn (helmLowerAsciiBytes refBytes) = false)) :
    helmRefIsExternal refBytes = true := by
  unfold helmRefIsExternal
  cases h with
  | inl h1 =>
    rw [h1]
    rfl
  | inr h234 =>
    cases h234 with
    | inl h2 =>
      rw [h2]
      cases isPrefixOf helmPrefixHttp (helmLowerAsciiBytes refBytes) <;> rfl
    | inr h34 =>
      cases h34 with
      | inl h3 =>
        rw [h3]
        cases isPrefixOf helmPrefixHttp (helmLowerAsciiBytes refBytes) <;>
        cases isPrefixOf helmPrefixHttps (helmLowerAsciiBytes refBytes) <;> rfl
      | inr h4 =>
        have hna : helmRefIsAllowedLocalOrUrn (helmLowerAsciiBytes refBytes) = false :=
          helmRefIsAllowedLocalOrUrn_false (helmLowerAsciiBytes refBytes) h4.1 h4.2.1 h4.2.2
        rw [hna]
        cases isPrefixOf helmPrefixHttp (helmLowerAsciiBytes refBytes) <;>
        cases isPrefixOf helmPrefixHttps (helmLowerAsciiBytes refBytes) <;>
        cases isPrefixOf helmPrefixFile (helmLowerAsciiBytes refBytes) <;> rfl

/-- H07 (`GHSA-93vf-7wpc-3qjq`): Universal soundness of `helmEvalSchemaRef` against Tier-1 `SchemaRefSafe`. -/
theorem h07_evalSchemaRef_sound
    (refBytes : List Nat) (valuesMatch : Bool) :
    SchemaRefSafe (helmLowerAsciiBytes refBytes)
      (helmEvalSchemaRef refBytes valuesMatch).refFetched
      (helmEvalSchemaRef refBytes valuesMatch).accepted := by
  refine ⟨?_, ?_⟩
  · intro hext
    have hx : helmRefIsExternal refBytes = true := helmRefIsExternal_of_disj refBytes hext
    unfold helmEvalSchemaRef
    rw [hx]
    exact ⟨rfl, rfl⟩
  · intro hacc
    unfold helmEvalSchemaRef at hacc ⊢
    cases hx : helmRefIsExternal refBytes with
    | true =>
      rw [hx] at hacc
      exact Bool.noConfusion hacc
    | false => rfl

/-- H07 boundary: `http://127.0.0.1/evil.json` `$ref` is denied with zero fetch. -/
theorem h07_evalSchemaRef_blocks_http_ssrf (valuesMatch : Bool) :
    let out := helmEvalSchemaRef [104, 116, 116, 112, 58, 47, 47, 49] valuesMatch
    out.refFetched = false ∧ out.accepted = false :=
  ⟨rfl, rfl⟩

/-- H07 boundary: uppercase `HTTP://127.0.0.1/evil.json` `$ref` is denied with zero fetch. -/
theorem h07_evalSchemaRef_blocks_upper_http_ssrf (valuesMatch : Bool) :
    let out := helmEvalSchemaRef [72, 84, 84, 80, 58, 47, 47, 49] valuesMatch
    out.refFetched = false ∧ out.accepted = false :=
  ⟨rfl, rfl⟩

/-- H07 boundary: `https://example.org/s.json` `$ref` is denied with zero fetch. -/
theorem h07_evalSchemaRef_blocks_https_ssrf (valuesMatch : Bool) :
    let out := helmEvalSchemaRef [104, 116, 116, 112, 115, 58, 47, 47] valuesMatch
    out.refFetched = false ∧ out.accepted = false :=
  ⟨rfl, rfl⟩

/-- H07 boundary: `file:///etc/passwd` `$ref` is denied with zero fetch. -/
theorem h07_evalSchemaRef_blocks_file_read (valuesMatch : Bool) :
    let out := helmEvalSchemaRef [102, 105, 108, 101, 58, 47, 47, 47] valuesMatch
    out.refFetched = false ∧ out.accepted = false :=
  ⟨rfl, rfl⟩

/-- H07 boundary: unregistered external scheme `ftp://127.0.0.1/x.json` is denied with zero fetch. -/
theorem h07_evalSchemaRef_blocks_unknown_scheme (valuesMatch : Bool) :
    let out := helmEvalSchemaRef [102, 116, 112, 58, 47, 47, 49] valuesMatch
    out.refFetched = false ∧ out.accepted = false :=
  ⟨rfl, rfl⟩

/-- H08 (`GHSA-2hw7-vh8c-mm54`): Universal soundness of `helmHttpRespAccept` against Tier-1 `HttpRespBoundSafe`. -/
theorem h08_httpRespAccept_sound (respBytes maxRespBytes : Nat) :
    HttpRespBoundSafe respBytes maxRespBytes (helmHttpRespAccept respBytes maxRespBytes) := by
  intro hacc hpos
  unfold helmHttpRespAccept at hacc
  cases hzero : decide (maxRespBytes = 0) with
  | true =>
    have heq : maxRespBytes = 0 := of_decide_eq_true hzero
    rw [heq] at hpos
    exact False.elim (Nat.not_lt_zero 0 hpos)
  | false =>
    rw [hzero] at hacc
    exact of_decide_eq_true hacc

/-- H08 exact boundary cliffs at `MaxIndexGetSize` (100 MiB) and `DefaultMaxHTTPResponseSize` (1 GiB). -/
theorem h08_httpRespAccept_exact_upstream_cliffs :
    helmHttpRespAccept HELM_MAX_INDEX_GET_SIZE HELM_MAX_INDEX_GET_SIZE = true ∧
    helmHttpRespAccept (HELM_MAX_INDEX_GET_SIZE + 1) HELM_MAX_INDEX_GET_SIZE = false ∧
    helmHttpRespAccept HELM_DEFAULT_MAX_HTTP_RESPONSE_SIZE HELM_DEFAULT_MAX_HTTP_RESPONSE_SIZE = true ∧
    helmHttpRespAccept (HELM_DEFAULT_MAX_HTTP_RESPONSE_SIZE + 1) HELM_DEFAULT_MAX_HTTP_RESPONSE_SIZE = false :=
  ⟨rfl, rfl, rfl, rfl⟩

end HelmCodeCert.Proofs

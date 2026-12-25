/-
  H07 (`GHSA-93vf-7wpc-3qjq`): Non-vacuity proofs for clean `helmEvalSchemaRef`.
-/
import HelmCodeCert.Proofs.SchemaAndHttpBoundsProofs
import HelmCodeCert.BugInjection.Historical.H07.Witness

namespace HelmCodeCert.BugInjection.Historical.H07

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h07_clean_accepts_benign :
    (helmEvalSchemaRef h07BenignInput.refBytes h07BenignInput.valuesMatch).accepted = true := rfl

theorem h07_clean_rejects_http_ssrf :
    (helmEvalSchemaRef h07AttackInput.refBytes h07AttackInput.valuesMatch).accepted = false := rfl

theorem h07_clean_zero_fetch_on_http_ssrf :
    (helmEvalSchemaRef h07AttackInput.refBytes h07AttackInput.valuesMatch).refFetched = false := rfl

theorem h07_clean_satisfies_spec_on_attack :
    SchemaRefSafe (helmLowerAsciiBytes h07AttackInput.refBytes)
      (helmEvalSchemaRef h07AttackInput.refBytes h07AttackInput.valuesMatch).refFetched
      (helmEvalSchemaRef h07AttackInput.refBytes h07AttackInput.valuesMatch).accepted :=
  h07_evalSchemaRef_sound h07AttackInput.refBytes h07AttackInput.valuesMatch

end HelmCodeCert.BugInjection.Historical.H07

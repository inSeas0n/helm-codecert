/-
  H08 (`GHSA-2hw7-vh8c-mm54`): Non-vacuity proofs for clean `helmHttpRespAccept`.
-/
import HelmCodeCert.Proofs.SchemaAndHttpBoundsProofs
import HelmCodeCert.BugInjection.Historical.H08.Witness

namespace HelmCodeCert.BugInjection.Historical.H08

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h08_clean_accepts_benign :
    helmHttpRespAccept h08BenignInput.respBytes h08BenignInput.maxRespBytes = true := rfl

theorem h08_clean_rejects_attack :
    helmHttpRespAccept h08AttackInput.respBytes h08AttackInput.maxRespBytes = false := rfl

theorem h08_clean_satisfies_spec_on_attack :
    HttpRespBoundSafe h08AttackInput.respBytes h08AttackInput.maxRespBytes
      (helmHttpRespAccept h08AttackInput.respBytes h08AttackInput.maxRespBytes) :=
  h08_httpRespAccept_sound h08AttackInput.respBytes h08AttackInput.maxRespBytes

end HelmCodeCert.BugInjection.Historical.H08

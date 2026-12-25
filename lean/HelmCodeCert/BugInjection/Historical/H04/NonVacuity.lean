/-
  H04 (`GHSA-qjw6-785x-f32h`): Non-vacuity proofs for clean OCI credential scoping.
-/
import HelmCodeCert.Proofs.PathAndOciScopeProofs
import HelmCodeCert.BugInjection.Historical.H04.Witness

namespace HelmCodeCert.BugInjection.Historical.H04

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h04_clean_sends_to_scoped_host :
    helmOciSendCreds h04BenignInput.scopedHost h04BenignInput.targetHost h04BenignInput.passAll = true := rfl

theorem h04_clean_blocks_unrelated_host :
    helmOciSendCreds h04AttackInput.scopedHost h04AttackInput.targetHost h04AttackInput.passAll = false := rfl

theorem h04_clean_satisfies_spec_on_attack :
    OciCredScopeSafe h04AttackInput.scopedHost h04AttackInput.targetHost h04AttackInput.passAll
      (helmOciSendCreds h04AttackInput.scopedHost h04AttackInput.targetHost h04AttackInput.passAll) :=
  h04_ociSendCreds_sound h04AttackInput.scopedHost h04AttackInput.targetHost h04AttackInput.passAll

end HelmCodeCert.BugInjection.Historical.H04

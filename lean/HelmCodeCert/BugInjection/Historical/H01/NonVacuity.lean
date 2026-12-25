/-
  H01 (`CVE-2026-35205`): Non-vacuity witness proofs for clean `helmPluginInstallOk`.
-/
import HelmCodeCert.Proofs.ProvenanceDigestProofs
import HelmCodeCert.BugInjection.Historical.H01.Witness

namespace HelmCodeCert.BugInjection.Historical.H01

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h01_clean_accepts_benign :
    helmPluginInstallOk h01BenignInput.verifyReq h01BenignInput.provPresent
      h01BenignInput.sigValid h01BenignInput.archiveBytes h01BenignInput.provDigest = true := by
  unfold helmPluginInstallOk h01BenignInput h01ArchiveBytes h01ValidDigest
  rw [ConstellationCore.CryptoPrim.sha256_abc_nist]
  rfl

theorem h01_clean_rejects_attack :
    helmPluginInstallOk h01AttackInput.verifyReq h01AttackInput.provPresent
      h01AttackInput.sigValid h01AttackInput.archiveBytes h01AttackInput.provDigest = false := rfl

theorem h01_clean_satisfies_spec_on_attack :
    PluginProvSafe h01AttackInput.verifyReq h01AttackInput.provPresent
      h01AttackInput.sigValid h01AttackInput.archiveBytes h01AttackInput.provDigest
      (helmPluginInstallOk h01AttackInput.verifyReq h01AttackInput.provPresent
        h01AttackInput.sigValid h01AttackInput.archiveBytes h01AttackInput.provDigest) :=
  h01_pluginInstallOk_sound h01AttackInput.verifyReq h01AttackInput.provPresent
    h01AttackInput.sigValid h01AttackInput.archiveBytes h01AttackInput.provDigest

end HelmCodeCert.BugInjection.Historical.H01

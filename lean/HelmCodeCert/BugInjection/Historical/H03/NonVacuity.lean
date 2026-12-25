/-
  H03 (`CVE-2026-35204` + `CVE-2026-35206`): Non-vacuity proofs for clean path jail validators.
-/
import HelmCodeCert.Proofs.PathAndOciScopeProofs
import HelmCodeCert.BugInjection.Historical.H03.Witness

namespace HelmCodeCert.BugInjection.Historical.H03

open HelmCodeCert.Spec
open HelmCodeCert.Proofs

theorem h03_clean_accepts_benign_chart :
    helmChartExpandNameValid h03BenignChartName = true := rfl

theorem h03_clean_rejects_dot_chart :
    helmChartExpandNameValid h03AttackDotName = false := rfl

theorem h03_clean_accepts_benign_plugin_ver :
    helmPluginVersionValid h03BenignPluginVer = true := rfl

theorem h03_clean_rejects_traversal_plugin_ver :
    helmPluginVersionValid h03AttackPluginVer = false := rfl

theorem h03_clean_satisfies_spec_on_dot :
    PathJailSafe h03AttackDotName (helmChartExpandNameValid h03AttackDotName) :=
  h03_chartExpandNameValid_sound h03AttackDotName

end HelmCodeCert.BugInjection.Historical.H03

/-
  H03 (`CVE-2026-35204` + `CVE-2026-35206`): Concrete plugin version traversal & dot-segment witnesses.
-/
import HelmCodeCert.Spec.PathAndOciScope

namespace HelmCodeCert.BugInjection.Historical.H03

/-- Benign chart name `"mychart"`. -/
def h03BenignChartName : List Nat := [109, 121, 99, 104, 97, 114, 116]

/-- Adversarial `Chart.yaml` name `"."` (`CVE-2026-35206`, extraction root collapse). -/
def h03AttackDotName : List Nat := [46]

/-- Benign plugin version `"1.2.3"`. -/
def h03BenignPluginVer : List Nat := [49, 46, 50, 46, 51]

/-- Adversarial plugin version `"../../pwn"` (`CVE-2026-35204`, path traversal). -/
def h03AttackPluginVer : List Nat := [46, 46, 47, 46, 46, 47, 112, 119, 110]

end HelmCodeCert.BugInjection.Historical.H03

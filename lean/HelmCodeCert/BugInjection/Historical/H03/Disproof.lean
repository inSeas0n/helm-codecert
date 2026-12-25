/-
  H03 (`CVE-2026-35204` + `CVE-2026-35206`): Constructive `ConstellationCore.BugCert` disproofs
  for BOTH reverted `Chart.yaml` extraction (`pkg/chart/v2/util/expand.go`) and reverted
  plugin metadata version check (`internal/plugin/metadata_v1.go`).
-/
import HelmCodeCert.BugInjection.Historical.H03.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H03

open HelmCodeCert.Spec
open ConstellationCore.ByteSec
open ConstellationCore.BugCert

/-- Reverted `Expand` (`CVE-2026-35206`): only checks `chartName != ""`, permitting `"."`. -/
def helmChartExpandNameReverted (name : List Nat) : Bool :=
  helmNonEmpty name

/-- Reverted `MetadataV1.Validate` (`CVE-2026-35204`): only checks `m.Version != ""`, permitting `"../../pwn"`. -/
def helmPluginVersionReverted (ver : List Nat) : Bool :=
  helmNonEmpty ver

/-- Boolean spec predicate for `PathJailSafe`. -/
def h03SpecBool (seg : List Nat) (accepted : Bool) : Bool :=
  (!accepted) || (helmNonEmpty seg && (!helmIsDotOrDotDot seg) && pathNormalizedSafe seg && helmHasNoSep seg)

theorem h03_reverted_chart_accepts_dot :
    helmChartExpandNameReverted h03AttackDotName = true := rfl

theorem h03_reverted_plugin_accepts_traversal :
    helmPluginVersionReverted h03AttackPluginVer = true := rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation (`CVE-2026-35206` dot-collapse). -/
theorem h03_reverted_violates_spec :
    ¬ (∀ name : List Nat, h03SpecBool name (helmChartExpandNameReverted name) = true) :=
  disproof_forall_bool (fun n => h03SpecBool n (helmChartExpandNameReverted n)) h03AttackDotName rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation (`CVE-2026-35204` plugin version traversal). -/
theorem h03_reverted_plugin_violates_spec :
    ¬ (∀ ver : List Nat, h03SpecBool ver (helmPluginVersionReverted ver) = true) :=
  disproof_forall_bool (fun v => h03SpecBool v (helmPluginVersionReverted v)) h03AttackPluginVer rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h03_clean_separates_reverted :
    helmChartExpandNameValid ≠ helmChartExpandNameReverted :=
  (clean_ne_buggy_of_bool_witness helmChartExpandNameReverted helmChartExpandNameValid h03AttackDotName rfl rfl).symm

/-- Direct Tier-1 `PathJailSafe` refutation on `"."`. -/
theorem h03_reverted_violates_tier1 :
    ¬ PathJailSafe h03AttackDotName (helmChartExpandNameReverted h03AttackDotName) := by
  intro hsafe
  exact (hsafe rfl).2.1 rfl

end HelmCodeCert.BugInjection.Historical.H03

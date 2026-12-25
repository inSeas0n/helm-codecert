/-
  H07 (`GHSA-93vf-7wpc-3qjq`): Constructive `ConstellationCore.BugCert` disproof of
  pre-patch `HTTPURLLoader` & `FileLoader` external JSON Schema `$ref` resolution
  (`pkg/chart/common/util/jsonschema.go:146-151`).
-/
import HelmCodeCert.BugInjection.Historical.H07.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H07

open HelmCodeCert.Spec
open ConstellationCore.BugCert

/-- Reverted `ValidateAgainstSingleSchema`: uses `HTTPURLLoader` / `FileLoader` for external
    `$ref` targets, issuing live network/file fetches (`refFetched = true`). -/
def helmEvalSchemaRefReverted (inp : H07Input) : HelmSchemaEvalOutcome :=
  if helmRefIsExternal inp.refBytes then
    { refFetched := true, accepted := inp.valuesMatch }
  else
    { refFetched := false, accepted := inp.valuesMatch }

def helmEvalSchemaRefClean (inp : H07Input) : HelmSchemaEvalOutcome :=
  helmEvalSchemaRef inp.refBytes inp.valuesMatch

def h07SpecBool (inp : H07Input) (out : HelmSchemaEvalOutcome) : Bool :=
  ((!helmRefIsExternal inp.refBytes) || ((!out.refFetched) && (!out.accepted))) &&
  ((!out.accepted) || (!out.refFetched))

/-- Constructive `BugCert.disproof_forall_bool` refutation (`http:` SSRF). -/
theorem h07_reverted_violates_spec :
    ¬ (∀ inp : H07Input, h07SpecBool inp (helmEvalSchemaRefReverted inp) = true) :=
  disproof_forall_bool (fun inp => h07SpecBool inp (helmEvalSchemaRefReverted inp)) h07AttackInput rfl

/-- Constructive `BugCert.disproof_forall_bool` refutation (`file:` arbitrary local read). -/
theorem h07_reverted_violates_file_clause :
    ¬ (∀ inp : H07Input, h07SpecBool inp (helmEvalSchemaRefReverted inp) = true) :=
  disproof_forall_bool (fun inp => h07SpecBool inp (helmEvalSchemaRefReverted inp)) h07AttackFileInput rfl

/-- Constructive separation via `BugCert.nonvacuous_separates`. -/
theorem h07_clean_separates_reverted :
    helmEvalSchemaRefClean ≠ helmEvalSchemaRefReverted :=
  nonvacuous_separates helmEvalSchemaRefClean helmEvalSchemaRefReverted h07AttackInput
    (fun heq => Bool.noConfusion (congrArg HelmSchemaEvalOutcome.refFetched heq))

end HelmCodeCert.BugInjection.Historical.H07

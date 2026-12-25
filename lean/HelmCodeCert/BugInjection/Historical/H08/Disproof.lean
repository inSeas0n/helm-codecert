/-
  H08 (`GHSA-2hw7-vh8c-mm54`): Constructive `ConstellationCore.BugCert` disproof of
  pre-patch unbounded `io.Copy(buf, resp.Body)` in `pkg/getter/httpgetter.go`.
-/
import HelmCodeCert.BugInjection.Historical.H08.NonVacuity

namespace HelmCodeCert.BugInjection.Historical.H08

open HelmCodeCert.Spec
open ConstellationCore.BugCert

/-- Reverted `HTTPGetter.get`: omits `newMaxResponseBytesReader`, accepting unbounded bodies. -/
def helmHttpRespReverted (_inp : H08Input) : Bool := true

def helmHttpRespClean (inp : H08Input) : Bool :=
  helmHttpRespAccept inp.respBytes inp.maxRespBytes

def h08SpecBool (inp : H08Input) (accepted : Bool) : Bool :=
  (!accepted) || decide (inp.maxRespBytes = 0) || decide (inp.respBytes ≤ inp.maxRespBytes)

/-- Constructive `BugCert.disproof_forall_bool` refutation. -/
theorem h08_reverted_violates_spec :
    ¬ (∀ inp : H08Input, h08SpecBool inp (helmHttpRespReverted inp) = true) :=
  disproof_forall_bool (fun inp => h08SpecBool inp (helmHttpRespReverted inp)) h08AttackInput rfl

/-- Constructive separation via `BugCert.clean_ne_buggy_of_bool_witness`. -/
theorem h08_clean_separates_reverted :
    helmHttpRespClean ≠ helmHttpRespReverted :=
  (clean_ne_buggy_of_bool_witness helmHttpRespReverted helmHttpRespClean h08AttackInput rfl rfl).symm

end HelmCodeCert.BugInjection.Historical.H08

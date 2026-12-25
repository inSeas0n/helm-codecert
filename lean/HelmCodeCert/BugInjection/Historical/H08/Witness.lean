/-
  H08 (`GHSA-2hw7-vh8c-mm54`): Concrete HTTP getter response reader ceiling witnesses.
-/
import HelmCodeCert.Spec.SchemaAndHttpBounds

namespace HelmCodeCert.BugInjection.Historical.H08

open HelmCodeCert.Spec

structure H08Input where
  respBytes : Nat
  maxRespBytes : Nat

def h08BenignInput : H08Input :=
  { respBytes := 1024, maxRespBytes := 1024 }

/-- Adversarial input: response body exceeds `MaxIndexGetSize` (100 MiB). -/
def h08AttackInput : H08Input :=
  { respBytes := HELM_MAX_INDEX_GET_SIZE + 1, maxRespBytes := HELM_MAX_INDEX_GET_SIZE }

end HelmCodeCert.BugInjection.Historical.H08

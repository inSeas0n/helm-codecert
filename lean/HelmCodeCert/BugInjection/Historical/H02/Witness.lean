/-
  H02 (`GHSA-7jrj-346p-74mh`): Concrete chart content cache digest witnesses.
-/
import HelmCodeCert.Spec.ProvenanceDigest

namespace HelmCodeCert.BugInjection.Historical.H02

open ConstellationCore.CryptoPrim

structure H02Input where
  payload : List Nat
  hasRepoDigest : Bool
  repoDigest : Digest256

/-- Benign input: chart payload `"abc"` with matching `index.yaml` SHA-256 digest. -/
def h02BenignInput : H02Input :=
  { payload := nistAbcBytes, hasRepoDigest := true, repoDigest := nistAbcDigest }

/-- Adversarial input: chart payload `"abc"` served under poisoned `nistEmptyDigest` in `index.yaml`. -/
def h02AttackInput : H02Input :=
  { payload := nistAbcBytes, hasRepoDigest := true, repoDigest := nistEmptyDigest }

end HelmCodeCert.BugInjection.Historical.H02

/-
  M01 (Structural Mutant): Concrete empty-digest chart content cache lookup witnesses.
-/
import HelmCodeCert.Spec.ProvenanceDigest

namespace HelmCodeCert.BugInjection.Mutants.M01

/-- Benign 32-byte SHA-256 digest length. -/
def m01BenignDigestLen : Nat := 32

/-- Adversarial empty digest (`len = 0`) that would collide with `[32]byte{}` zero-key cache entry. -/
def m01AttackDigestLen : Nat := 0

end HelmCodeCert.BugInjection.Mutants.M01

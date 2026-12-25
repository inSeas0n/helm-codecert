/-
  H01 (`CVE-2026-35205` / `GHSA-q5jf-9vfq-h4h7`): Concrete attack & benign witnesses.
-/
import HelmCodeCert.Spec.ProvenanceDigest

namespace HelmCodeCert.BugInjection.Historical.H01

open ConstellationCore.CryptoPrim

/-- Benign archive payload (`"abc"` = NIST FIPS 180-4 test vector). -/
def h01ArchiveBytes : List Nat := nistAbcBytes

/-- Matching SHA-256 digest of `h01ArchiveBytes`. -/
def h01ValidDigest : Digest256 := nistAbcDigest

/-- Benign input: `--verify` true with valid `.prov`, valid signature, matching digest. -/
structure H01Input where
  verifyReq : Bool
  provPresent : Bool
  sigValid : Bool
  archiveBytes : List Nat
  provDigest : Digest256

def h01BenignInput : H01Input :=
  { verifyReq := true, provPresent := true, sigValid := true,
    archiveBytes := h01ArchiveBytes, provDigest := h01ValidDigest }

/-- Adversarial input: `--verify` true with missing `.prov` (`provPresent = false`). -/
def h01AttackInput : H01Input :=
  { verifyReq := true, provPresent := false, sigValid := false,
    archiveBytes := h01ArchiveBytes, provDigest := nistEmptyDigest }

end HelmCodeCert.BugInjection.Historical.H01

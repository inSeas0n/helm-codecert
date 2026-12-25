/-
  H07 (`GHSA-93vf-7wpc-3qjq`): Concrete JSON Schema `$ref` SSRF & local file-read witnesses.
-/
import HelmCodeCert.Spec.SchemaAndHttpBounds

namespace HelmCodeCert.BugInjection.Historical.H07

open HelmCodeCert.Spec

structure H07Input where
  refBytes : List Nat
  valuesMatch : Bool

/-- Benign same-document JSON Pointer `$ref`: `"#/$defs/v"`. -/
def h07BenignRef : List Nat := [35, 47, 36, 100, 101, 102, 115, 47, 118]

/-- Adversarial remote SSRF `$ref`: `"http://127.0.0.1/evil.json"`. -/
def h07AttackHttpRef : List Nat :=
  [104, 116, 116, 112, 58, 47, 47, 49, 50, 55, 46, 48, 46, 48, 46, 49, 47, 101, 118, 105, 108]

/-- Adversarial local file-read `$ref`: `"file:///etc/passwd"`. -/
def h07AttackFileRef : List Nat :=
  [102, 105, 108, 101, 58, 47, 47, 47, 101, 116, 99, 47, 112, 97, 115, 115, 119, 100]

def h07BenignInput : H07Input :=
  { refBytes := h07BenignRef, valuesMatch := true }

def h07AttackInput : H07Input :=
  { refBytes := h07AttackHttpRef, valuesMatch := true }

def h07AttackFileInput : H07Input :=
  { refBytes := h07AttackFileRef, valuesMatch := true }

end HelmCodeCert.BugInjection.Historical.H07

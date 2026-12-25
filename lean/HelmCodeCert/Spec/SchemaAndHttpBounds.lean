/-
  HelmCodeCert — Pillar P4 Tier-2 Model: JSON Schema `$ref` SSRF Guard & HTTP Getter Bounds
  Targets:
    - H07 (`GHSA-93vf-7wpc-3qjq`): `pkg/chart/common/util/jsonschema.go:125-171` (`deniedURLLoader` at `:146-151`)
    - H08 (`GHSA-2hw7-vh8c-mm54`): `pkg/getter/httpgetter.go:106-115`, `pkg/getter/responsereader.go:25-70`,
      `pkg/getter/getter.go:215`, `pkg/repo/v1/chartrepo.go:61`
  Consumes: `ConstellationCore.ByteSec`.
-/
import HelmCodeCert.Spec.SecuritySpec

namespace HelmCodeCert.Spec

open ConstellationCore.ByteSec

/-- Exact upstream default `getter.DefaultMaxHTTPResponseSize` (`pkg/getter/getter.go:215`): 1 GiB. -/
def HELM_DEFAULT_MAX_HTTP_RESPONSE_SIZE : Nat := 1073741824

/-- Exact upstream default `repo.MaxIndexGetSize` (`pkg/repo/v1/chartrepo.go:61`): 100 MiB. -/
def HELM_MAX_INDEX_GET_SIZE : Nat := 104857600

/-- ASCII lowercase normalization for URI scheme comparison (0 axioms). -/
def helmLowerAsciiByte (b : Nat) : Nat :=
  if decide (65 ≤ b) && decide (b ≤ 90) then b + 32 else b

def helmLowerAsciiBytes : List Nat → List Nat
  | [] => []
  | b :: rest => helmLowerAsciiByte b :: helmLowerAsciiBytes rest

/-- ASCII prefix `"http:"`. -/
def helmPrefixHttp : List Nat := [104, 116, 116, 112, 58]

/-- ASCII prefix `"https:"`. -/
def helmPrefixHttps : List Nat := [104, 116, 116, 112, 115, 58]

/-- ASCII prefix `"file:"`. -/
def helmPrefixFile : List Nat := [102, 105, 108, 101, 58]

/-- ASCII prefix `"#/"` (same-document JSON Pointer). -/
def helmPrefixLocalFrag : List Nat := [35, 47]

/-- ASCII prefix `"urn:"` (back-compat URN loader in `jsonschema.go:150`). -/
def helmPrefixUrn : List Nat := [117, 114, 110, 58]

/-- True iff lowercase `$ref` URI is empty (inline schema), local `#/...`, or `urn:...`. -/
def helmRefIsAllowedLocalOrUrn : List Nat → Bool
  | [] => true
  | b :: rest =>
    isPrefixOf helmPrefixLocalFrag (b :: rest) || isPrefixOf helmPrefixUrn (b :: rest)

/-- True iff `$ref` URI is denied (case-insensitive `http:`, `https:`, `file:`, or unknown external scheme). -/
def helmRefIsExternal (refBytes : List Nat) : Bool :=
  isPrefixOf helmPrefixHttp (helmLowerAsciiBytes refBytes) ||
  isPrefixOf helmPrefixHttps (helmLowerAsciiBytes refBytes) ||
  isPrefixOf helmPrefixFile (helmLowerAsciiBytes refBytes) ||
  (!helmRefIsAllowedLocalOrUrn (helmLowerAsciiBytes refBytes))

/-- Outcome of `ValidateAgainstSingleSchema` (`pkg/chart/common/util/jsonschema.go:125-171`). -/
structure HelmSchemaEvalOutcome where
  refFetched : Bool
  accepted : Bool

/-- H07 (`pkg/chart/common/util/jsonschema.go:146-151`):
    denies `http:`, `https:`, `file:` (case-insensitive via `net/url.Parse`), and unregistered external
    schemes without issuing any fetch (`refFetched = false`); permits inline, `#/...`, or `urn:` refs
    when chart values satisfy the schema (`valuesMatch = true`). -/
def helmEvalSchemaRef (refBytes : List Nat) (valuesMatch : Bool) : HelmSchemaEvalOutcome :=
  if helmRefIsExternal refBytes then
    { refFetched := false, accepted := false }
  else
    { refFetched := false, accepted := valuesMatch }

/-- H08 (`pkg/getter/httpgetter.go:106-115`, `pkg/getter/responsereader.go:25-70`):
    when `maxRespBytes > 0`, `newMaxResponseBytesReader` rejects any response body exceeding `maxRespBytes`. -/
def helmHttpRespAccept (respBytes maxRespBytes : Nat) : Bool :=
  if decide (maxRespBytes = 0) then
    true
  else
    decide (respBytes ≤ maxRespBytes)

end HelmCodeCert.Spec

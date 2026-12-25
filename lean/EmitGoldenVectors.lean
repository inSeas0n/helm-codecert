/-
  HelmCodeCert — Deterministic Pure-Init Golden Vector Emitter (`artifacts/golden_vectors.json`)
  Emits 200 balanced live vectors (20 per target x 10 targets: H01-H08 + M01-M02; 100 accept + 100 reject)
  directly evaluated by the verified Tier-2 Lean models and serialized via `ConstellationCore.WireJson`.
-/
import HelmCodeCert

open HelmCodeCert.Spec
open ConstellationCore.CryptoPrim
open ConstellationCore.WireJson

private def asciiBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.toNat)

private def mkVec (id bugId layer : String) (expectedOk : Bool) (paramsObj : String) : String :=
  jObj [
    jField "id" (jStr id),
    jField "bug_id" (jStr bugId),
    jField "layer" (jStr layer),
    jField "expected_ok" (jBool expectedOk),
    jField "params" paramsObj
  ]

-- H01 (20 vectors: 10 accept + 10 reject): Plugin provenance verification (`CVE-2026-35205`)
private def h01Cases : List (String × Bool × Bool × Bool × String × String) := [
  ("h01_acc_01", false, false, false, "plug-a", "plug-a"),
  ("h01_acc_02", false, true,  false, "plug-b", "plug-x"),
  ("h01_acc_03", false, false, true,  "plug-c", "plug-c"),
  ("h01_acc_04", false, true,  true,  "plug-d", "plug-d"),
  ("h01_acc_05", false, false, false, "plug-e", "other"),
  ("h01_acc_06", true,  true,  true,  "abc",    "abc"),
  ("h01_acc_07", true,  true,  true,  "helm-plug-1", "helm-plug-1"),
  ("h01_acc_08", true,  true,  true,  "helm-plug-2", "helm-plug-2"),
  ("h01_acc_09", true,  true,  true,  "helm-plug-3", "helm-plug-3"),
  ("h01_acc_10", true,  true,  true,  "helm-plug-4", "helm-plug-4"),
  ("h01_rej_01", true,  false, false, "abc",    "abc"),
  ("h01_rej_02", true,  false, true,  "plug-1", "plug-1"),
  ("h01_rej_03", true,  false, false, "plug-2", "other"),
  ("h01_rej_04", true,  false, true,  "plug-3", "plug-3"),
  ("h01_rej_05", true,  true,  false, "plug-4", "plug-4"),
  ("h01_rej_06", true,  true,  false, "plug-5", "plug-5"),
  ("h01_rej_07", true,  true,  false, "plug-6", "other"),
  ("h01_rej_08", true,  true,  true,  "plug-7", "tampered-7"),
  ("h01_rej_09", true,  true,  true,  "plug-8", "tampered-8"),
  ("h01_rej_10", true,  true,  true,  "plug-9", "tampered-9")
]

private def emitH01 : List String :=
  h01Cases.map fun (vid, vreq, prov, sig, pay, provPay) =>
    let pBytes := asciiBytes pay
    let provDig := sha256Bytes (asciiBytes provPay)
    let ok := helmPluginInstallOk vreq prov sig pBytes provDig
    let digMatch := digestEq (sha256Bytes pBytes) provDig
    let params := jObj [
      jField "verify_req" (jBool vreq),
      jField "prov_present" (jBool prov),
      jField "sig_valid" (jBool sig),
      jField "payload_ascii" (jStr pay),
      jField "prov_payload_ascii" (jStr provPay),
      jField "digest_matches" (jBool digMatch),
      jField "archive_sha256" (jStr (sha256Hex pBytes))
    ]
    mkVec vid "H01" "1B_whitebox_plugin_installer" ok params

-- H02 (20 vectors: 10 accept + 10 reject): Chart content cache SHA-256 verification (`GHSA-7jrj-346p-74mh`)
private def h02Cases : List (String × String × Bool × String) := [
  ("h02_acc_01", "chart-payload-01", true,  "chart-payload-01"),
  ("h02_acc_02", "chart-payload-02", true,  "chart-payload-02"),
  ("h02_acc_03", "chart-payload-03", true,  "chart-payload-03"),
  ("h02_acc_04", "chart-payload-04", true,  "chart-payload-04"),
  ("h02_acc_05", "chart-payload-05", true,  "chart-payload-05"),
  ("h02_acc_06", "abc",              true,  "abc"),
  ("h02_acc_07", "chart-nodig-07",   false, ""),
  ("h02_acc_08", "chart-nodig-08",   false, ""),
  ("h02_acc_09", "chart-nodig-09",   false, ""),
  ("h02_acc_10", "chart-nodig-10",   false, ""),
  ("h02_rej_01", "chart-bad-01",     true,  "wrong-01"),
  ("h02_rej_02", "chart-bad-02",     true,  "wrong-02"),
  ("h02_rej_03", "chart-bad-03",     true,  "wrong-03"),
  ("h02_rej_04", "chart-bad-04",     true,  "wrong-04"),
  ("h02_rej_05", "chart-bad-05",     true,  "wrong-05"),
  ("h02_rej_06", "chart-bad-06",     true,  "wrong-06"),
  ("h02_rej_07", "chart-bad-07",     true,  "wrong-07"),
  ("h02_rej_08", "chart-bad-08",     true,  "wrong-08"),
  ("h02_rej_09", "chart-bad-09",     true,  "wrong-09"),
  ("h02_rej_10", "abc",              true,  "")
]

private def emitH02 : List String :=
  h02Cases.map fun (vid, pay, hasDig, claimPay) =>
    let pBytes := asciiBytes pay
    let rDig := sha256Bytes (asciiBytes claimPay)
    let out := helmCachePutCheck pBytes hasDig rDig
    let repoHex := if hasDig then digest256ToHex rDig else ""
    let params := jObj [
      jField "payload_ascii" (jStr pay),
      jField "has_repo_digest" (jBool hasDig),
      jField "repo_digest_hex" (jStr repoHex),
      jField "expected_cache_key_hex" (jStr (helmCacheKeyHex out))
    ]
    mkVec vid "H02" "1A_exported_downloader" out.cachedOk params

-- H03 (20 vectors: 10 accept + 10 reject; 10 Chart.yaml expand + 10 plugin MetadataV1)
private def h03ChartCases : List (String × String) := [
  ("h03_chart_acc_01", "alpha"),
  ("h03_chart_acc_02", "my-chart"),
  ("h03_chart_acc_03", "web_app"),
  ("h03_chart_acc_04", "app123"),
  ("h03_chart_acc_05", "svc.v1"),
  ("h03_chart_rej_01", "."),
  ("h03_chart_rej_02", ".."),
  ("h03_chart_rej_03", "a/b"),
  ("h03_chart_rej_04", "../escape"),
  ("h03_chart_rej_05", "")
]

private def h03PluginCases : List (String × String) := [
  ("h03_plug_acc_01", "1.0.0"),
  ("h03_plug_acc_02", "0.1.0"),
  ("h03_plug_acc_03", "2.3.4-alpha.1"),
  ("h03_plug_acc_04", "10.20.30+build.7"),
  ("h03_plug_acc_05", "4.3.3"),
  ("h03_plug_rej_01", "../1.0.0"),
  ("h03_plug_rej_02", "1.0.0/../../pwn"),
  ("h03_plug_rej_03", "."),
  ("h03_plug_rej_04", ".."),
  ("h03_plug_rej_05", "1.0\\..\\x")
]

private def emitH03 : List String :=
  (h03ChartCases.map fun (vid, name) =>
    let ok := helmChartExpandNameValid (asciiBytes name)
    let params := jObj [
      jField "kind" (jStr "chart_expand"),
      jField "value" (jStr name)
    ]
    mkVec vid "H03" "1A_exported_chart_expand" ok params)
  ++
  (h03PluginCases.map fun (vid, ver) =>
    let ok := helmPluginVersionValid (asciiBytes ver)
    let params := jObj [
      jField "kind" (jStr "plugin_version"),
      jField "value" (jStr ver)
    ]
    mkVec vid "H03" "1B_whitebox_plugin_metadata" ok params)

-- H04 (20 vectors: 10 accept + 10 reject): OCI CLI credential host-scoping (`GHSA-qjw6-785x-f32h`)
private def h04Cases : List (String × String × String × Bool) := [
  ("h04_acc_01", "host_a", "host_a", false),
  ("h04_acc_02", "host_b", "host_b", false),
  ("h04_acc_03", "host_a", "host_a", false),
  ("h04_acc_04", "host_b", "host_b", false),
  ("h04_acc_05", "host_a", "host_a", true),
  ("h04_acc_06", "host_a", "host_b", true),
  ("h04_acc_07", "host_b", "host_a", true),
  ("h04_acc_08", "",       "host_a", true),
  ("h04_acc_09", "",       "host_b", true),
  ("h04_acc_10", "host_b", "host_b", true),
  ("h04_rej_01", "host_a", "host_b", false),
  ("h04_rej_02", "host_b", "host_a", false),
  ("h04_rej_03", "host_a", "host_b", false),
  ("h04_rej_04", "host_b", "host_a", false),
  ("h04_rej_05", "",       "host_a", false),
  ("h04_rej_06", "",       "host_b", false),
  ("h04_rej_07", "host_c", "host_a", false),
  ("h04_rej_08", "host_c", "host_b", false),
  ("h04_rej_09", "host_a", "host_c", false),
  ("h04_rej_10", "host_b", "host_c", false)
]

private def emitH04 : List String :=
  h04Cases.map fun (vid, scopedSlot, targetSlot, passAll) =>
    let ok := helmOciSendCreds (asciiBytes scopedSlot) (asciiBytes targetSlot) passAll
    let params := jObj [
      jField "scoped_slot" (jStr scopedSlot),
      jField "target_slot" (jStr targetSlot),
      jField "pass_all" (jBool passAll)
    ]
    mkVec vid "H04" "1A_exported_registry_client" ok params

-- H05 (20 vectors: 10 accept + 10 reject): `helm dependency build --verify` fail-closed (`GHSA-pc4m-vgvp-h97q`)
private def h05Cases : List (String × Bool × Bool × Bool × String) := [
  ("h05_acc_01", false, false, false, "0.1.0"),
  ("h05_acc_02", false, true,  false, "0.1.1"),
  ("h05_acc_03", false, false, true,  "0.1.2"),
  ("h05_acc_04", false, true,  true,  "0.1.3"),
  ("h05_acc_05", false, false, false, "0.1.4"),
  ("h05_acc_06", true,  true,  true,  "0.2.0"),
  ("h05_acc_07", true,  true,  true,  "0.2.1"),
  ("h05_acc_08", true,  true,  true,  "0.2.2"),
  ("h05_acc_09", true,  true,  true,  "0.2.3"),
  ("h05_acc_10", true,  true,  true,  "0.2.4"),
  ("h05_rej_01", true,  false, false, "0.3.0"),
  ("h05_rej_02", true,  false, false, "0.3.1"),
  ("h05_rej_03", true,  false, true,  "0.3.2"),
  ("h05_rej_04", true,  false, true,  "0.3.3"),
  ("h05_rej_05", true,  false, false, "0.3.4"),
  ("h05_rej_06", true,  true,  false, "0.4.0"),
  ("h05_rej_07", true,  true,  false, "0.4.1"),
  ("h05_rej_08", true,  true,  false, "0.4.2"),
  ("h05_rej_09", true,  true,  false, "0.4.3"),
  ("h05_rej_10", true,  true,  false, "0.4.4")
]

private def emitH05 : List String :=
  h05Cases.map fun (vid, vflag, prov, sig, ver) =>
    let ok := helmDepBuildOk vflag prov sig
    let params := jObj [
      jField "verify_flag" (jBool vflag),
      jField "prov_present" (jBool prov),
      jField "sig_valid" (jBool sig),
      jField "chart_version" (jStr ver)
    ]
    mkVec vid "H05" "1B_whitebox_dep_build" ok params

-- H06 (20 vectors: 10 accept + 10 reject): Archive entry count, depth & byte budget (`GHSA-57p9` + `GHSA-h9jf`)
private def h06Cases : List (String × Nat × Nat × Nat × Nat × Nat × Nat) := [
  ("h06_acc_01", 2,  8, 0, 3, 256,   1024),
  ("h06_acc_02", 4,  8, 0, 3, 512,   1024),
  ("h06_acc_03", 8,  8, 0, 3, 1024,  1024),
  ("h06_acc_04", 3,  6, 0, 2, 2048,  2048),
  ("h06_acc_05", 5,  5, 0, 2, 1000,  2048),
  ("h06_acc_06", 2, 10, 0, 1, 512,   512),
  ("h06_acc_07", 4, 20, 1, 3, 1024,  65536),
  ("h06_acc_08", 6, 20, 2, 3, 1536,  65536),
  ("h06_acc_09", 8, 20, 3, 3, 2048,  65536),
  ("h06_acc_10", 6, 20, 2, 2, 1536,  65536),
  ("h06_rej_01", 9,  8, 0, 3, 512,   65536),
  ("h06_rej_02", 12, 8, 0, 3, 512,   65536),
  ("h06_rej_03", 6,  5, 0, 3, 512,   65536),
  ("h06_rej_04", 11, 10, 0, 3, 512,  65536),
  ("h06_rej_05", 10, 40, 4, 3, 2048, 65536),
  ("h06_rej_06", 12, 40, 5, 3, 2048, 65536),
  ("h06_rej_07", 8,  40, 3, 2, 2048, 65536),
  ("h06_rej_08", 2,  8, 0, 3, 1025,  1024),
  ("h06_rej_09", 2,  8, 0, 3, 2049,  2048),
  ("h06_rej_10", 2,  8, 0, 3, 513,   512)
]

private def emitH06 : List String :=
  h06Cases.map fun (vid, entries, maxE, depth, maxD, bytes, maxB) =>
    let ok := helmArchiveBudgetOk entries maxE depth maxD bytes maxB
    let params := jObj [
      jField "entries" (jNat entries),
      jField "max_entries" (jNat maxE),
      jField "depth" (jNat depth),
      jField "max_depth" (jNat maxD),
      jField "total_bytes" (jNat bytes),
      jField "max_bytes" (jNat maxB)
    ]
    mkVec vid "H06" "1A_exported_archive_loader" ok params

-- H07 (20 vectors: 10 accept + 10 reject): JSON Schema `$ref` SSRF & file-read denial (`GHSA-93vf-7wpc-3qjq`)
private def h07Cases : List (String × String × Bool) := [
  ("h07_acc_01", "",                         true),
  ("h07_acc_02", "",                         true),
  ("h07_acc_03", "#/$defs/strVal",           true),
  ("h07_acc_04", "#/$defs/intVal",           true),
  ("h07_acc_05", "#/$defs/nestedA",          true),
  ("h07_acc_06", "#/$defs/nestedB",          true),
  ("h07_acc_07", "#/$defs/objVal",           true),
  ("h07_acc_08", "#/$defs/boolVal",          true),
  ("h07_acc_09", "urn:example:helm:test:v1", true),
  ("h07_acc_10", "urn:example:helm:test:v2", true),
  ("h07_rej_01", "http://LOOPBACK/a.json",   true),
  ("h07_rej_02", "http://LOOPBACK/b.json",   true),
  ("h07_rej_03", "HTTP://LOOPBACK/upper.json", true),
  ("h07_rej_04", "http://127.0.0.1:1/x.json", true),
  ("h07_rej_05", "https://127.0.0.1:1/s.json", true),
  ("h07_rej_06", "ftp://127.0.0.1/x.json",   true),
  ("h07_rej_07", "file:///etc/passwd",       true),
  ("h07_rej_08", "file:///etc/hostname",     true),
  ("h07_rej_09", "#/$defs/strVal",           false),
  ("h07_rej_10", "#/$defs/intVal",           false)
]

private def emitH07 : List String :=
  h07Cases.map fun (vid, refUri, valsMatch) =>
    let out := helmEvalSchemaRef (asciiBytes refUri) valsMatch
    let params := jObj [
      jField "ref_uri" (jStr refUri),
      jField "values_match" (jBool valsMatch),
      jField "expected_fetched" (jBool out.refFetched)
    ]
    mkVec vid "H07" "1A_exported_jsonschema" out.accepted params

-- H08 (20 vectors: 10 accept + 10 reject): HTTP getter response reader byte cap (`GHSA-2hw7-vh8c-mm54`)
private def h08Cases : List (String × Nat × Nat) := [
  ("h08_acc_01", 0,     1024),
  ("h08_acc_02", 1,     1024),
  ("h08_acc_03", 512,   1024),
  ("h08_acc_04", 1023,  1024),
  ("h08_acc_05", 1024,  1024),
  ("h08_acc_06", 0,     64),
  ("h08_acc_07", 64,    64),
  ("h08_acc_08", 4096,  4096),
  ("h08_acc_09", 8192,  16384),
  ("h08_acc_10", 2048,  0),
  ("h08_rej_01", 1025,  1024),
  ("h08_rej_02", 1026,  1024),
  ("h08_rej_03", 2048,  1024),
  ("h08_rej_04", 65,    64),
  ("h08_rej_05", 128,   64),
  ("h08_rej_06", 4097,  4096),
  ("h08_rej_07", 8192,  4096),
  ("h08_rej_08", 16385, 16384),
  ("h08_rej_09", 32768, 16384),
  ("h08_rej_10", 513,   512)
]

private def emitH08 : List String :=
  h08Cases.map fun (vid, respB, maxB) =>
    let ok := helmHttpRespAccept respB maxB
    let params := jObj [
      jField "resp_bytes" (jNat respB),
      jField "max_resp_bytes" (jNat maxB)
    ]
    mkVec vid "H08" "1A_exported_http_getter" ok params

-- M01 (20 vectors: 10 accept + 10 reject): Chart cache lookup requires exact 32-byte digest
private def m01Cases : List (String × Nat × String) := [
  ("m01_acc_01", 32, "cache-hit-01"),
  ("m01_acc_02", 32, "cache-hit-02"),
  ("m01_acc_03", 32, "cache-hit-03"),
  ("m01_acc_04", 32, "cache-hit-04"),
  ("m01_acc_05", 32, "cache-hit-05"),
  ("m01_acc_06", 32, "cache-hit-06"),
  ("m01_acc_07", 32, "cache-hit-07"),
  ("m01_acc_08", 32, "cache-hit-08"),
  ("m01_acc_09", 32, "cache-hit-09"),
  ("m01_acc_10", 32, "cache-hit-10"),
  ("m01_rej_01", 0,  "empty-01"),
  ("m01_rej_02", 0,  "empty-02"),
  ("m01_rej_03", 0,  "empty-03"),
  ("m01_rej_04", 0,  "empty-04"),
  ("m01_rej_05", 0,  "empty-05"),
  ("m01_rej_06", 1,  "short-01"),
  ("m01_rej_07", 4,  "short-04"),
  ("m01_rej_08", 16, "short-16"),
  ("m01_rej_09", 31, "short-31"),
  ("m01_rej_10", 33, "long-33")
]

private def emitM01 : List String :=
  m01Cases.map fun (vid, dlen, tag) =>
    let ok := helmCacheShouldLookup dlen
    let params := jObj [
      jField "digest_len" (jNat dlen),
      jField "tag" (jStr tag)
    ]
    mkVec vid "M01" "1A_exported_cache_m01" ok params

-- M02 (20 vectors: 10 accept + 10 reject): 3-level nested subchart cumulative byte budget
private def m02Cases : List (String × Nat × Nat × Nat × Nat) := [
  ("m02_acc_01", 512,  512,  512,  8192),
  ("m02_acc_02", 1024, 1024, 1024, 8192),
  ("m02_acc_03", 1500, 1500, 1500, 8192),
  ("m02_acc_04", 2000, 2000, 2000, 8192),
  ("m02_acc_05", 2000, 1500, 1000, 8192),
  ("m02_acc_06", 1000, 2000, 3000, 10000),
  ("m02_acc_07", 2500, 2500, 2500, 10000),
  ("m02_acc_08", 3000, 2000, 2000, 10000),
  ("m02_acc_09", 4000, 4000, 4000, 16384),
  ("m02_acc_10", 5000, 4000, 4000, 16384),
  ("m02_rej_01", 3000, 3000, 3000, 8192),
  ("m02_rej_02", 3500, 3000, 2500, 8192),
  ("m02_rej_03", 2800, 2800, 2800, 8192),
  ("m02_rej_04", 4000, 2500, 2500, 8192),
  ("m02_rej_05", 4000, 4000, 4000, 10000),
  ("m02_rej_06", 3500, 3500, 3500, 10000),
  ("m02_rej_07", 4500, 3000, 3000, 10000),
  ("m02_rej_08", 6000, 6000, 6000, 16384),
  ("m02_rej_09", 5600, 5600, 5600, 16384),
  ("m02_rej_10", 7000, 5000, 5000, 16384)
]

private def emitM02 : List String :=
  m02Cases.map fun (vid, pB, s1B, s2B, maxB) =>
    let ok := helmCumulativeSubchartOk pB s1B s2B maxB
    let params := jObj [
      jField "parent_bytes" (jNat pB),
      jField "sub1_bytes" (jNat s1B),
      jField "sub2_bytes" (jNat s2B),
      jField "max_bytes" (jNat maxB)
    ]
    mkVec vid "M02" "1A_exported_subchart_m02" ok params

private def allVectors : List String :=
  emitH01 ++ emitH02 ++ emitH03 ++ emitH04 ++ emitH05 ++
  emitH06 ++ emitH07 ++ emitH08 ++ emitM01 ++ emitM02

private def renderGoldenJson : String :=
  "{\n" ++
  "  \"schema_version\": \"helm-codecert-golden-vectors-v1\",\n" ++
  "  \"project\": \"HelmCodeCert\",\n" ++
  "  \"upstream_repo\": \"https://github.com/helm/helm\",\n" ++
  "  \"upstream_tag\": \"v4.3.3\",\n" ++
  "  \"upstream_commit\": \"cd79a8946f4c14b5c153fe988f14d0b2fe32f11c\",\n" ++
  "  \"total_vectors\": " ++ toString allVectors.length ++ ",\n" ++
  "  \"vectors\": [\n" ++
  String.intercalate ",\n" (allVectors.map (fun s => "    " ++ s)) ++
  "\n  ]\n}\n"

def main (args : List String) : IO Unit := do
  let payload := renderGoldenJson
  match args with
  | ["--stdout"] =>
    IO.print payload
  | [outPath] =>
    IO.FS.writeFile outPath payload
  | _ =>
    IO.print payload

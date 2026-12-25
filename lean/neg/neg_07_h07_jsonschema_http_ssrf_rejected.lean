import HelmCodeCert

-- Negative control 07 (H07): JSON Schema validator MUST reject external `http:` `$ref` SSRF target.
theorem neg_07_h07_jsonschema_http_ssrf_rejected :
    (HelmCodeCert.Spec.helmEvalSchemaRef
      HelmCodeCert.BugInjection.Historical.H07.h07AttackHttpRef true).accepted = true := by
  decide

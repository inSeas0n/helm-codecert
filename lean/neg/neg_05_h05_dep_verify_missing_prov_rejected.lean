import HelmCodeCert

-- Negative control 05 (H05): `helm dependency build --verify` MUST reject missing dependency `.prov`.
theorem neg_05_h05_dep_verify_missing_prov_rejected :
    HelmCodeCert.Spec.helmDepBuildOk true false false = true := by
  decide

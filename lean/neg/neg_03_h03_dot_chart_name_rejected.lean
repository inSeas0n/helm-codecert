import HelmCodeCert

-- Negative control 03 (H03): clean Chart.yaml expansion MUST reject dot-segment `"."`.
theorem neg_03_h03_dot_chart_name_rejected :
    HelmCodeCert.Spec.helmChartExpandNameValid [46] = true := by
  decide

import HelmCodeCert

-- Negative control 08 (H08): HTTP getter MUST reject response body exceeding MaxIndexGetSize.
theorem neg_08_h08_http_response_overflow_rejected :
    HelmCodeCert.Spec.helmHttpRespAccept 104857601 104857600 = true := by
  decide

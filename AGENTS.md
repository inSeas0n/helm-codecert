# AGENTS.md — HelmCodeCert (`#97`)

Repo: `helm-codecert` (`v1.0.0`, Pure-Init Lean `4.37.0` + Pure-Go `CGO_ENABLED=0` verification of `helm/helm v4.3.3`, `cd79a8946f4c14b5c153fe988f14d0b2fe32f11c`, consuming `ConstellationCore v1.7.0` across 7 pillars).

## Invariants

- **Read-Only Upstream:** Never edit `third_party/helm/`. Apply `patches/{H01..H08,M01,M02}.diff` and `harness/whitebox/*_test.go` (`helm_whitebox`) strictly inside disposable TempDirs (`-mod=readonly`, `CGO_ENABLED=0`, `GOWORK=off`, `GOPROXY=off`).
- **Zero-Choice Lean:** Build under `lean/` (`-DwarningAsError=true -Dwarn.sorry=true`); keep `0` Mathlib/`sorryAx`/`native_decide`/`grind`/`Classical.choice`/`Quot.sound` across all `114` public project theorems (`113 [] + 1 [propext]`, `61` Palomar pins, `10/10` neg controls). Never edit `lean/Vendor/ConstellationCoreSingle.lean` (`v1.7.0`, Zenodo `10.5281/zenodo.25640207`).
- **Dual-TCB & Safe Host:** Keep Tier-1 (`SecuritySpec.lean`) `<= 5.0%` of project-owned LOC (`44 / 6,671 = 0.6596%`, excluding `Vendor/`). Keep `0` Go `"unsafe"`, `"C"`, or `//go:linkname` and `0` Python `eval`/`exec`/`ctypes`.
- **Embargo Wall:** If `scripts/audit_live_helm.py` latches `auto_embargo_latched: true`, emit `0` HF rows, keep `0` remotes, and follow `SECURITY.md`.

## Verification Commands (Run from Repository Root)

```bash
(cd lean && lake build && lake env lean -D warningAsError=true -D warn.sorry=true --run EmitGoldenVectors.lean --stdout | diff -u ../artifacts/golden_vectors.json -)
(cd harness && CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off GOPROXY=off go test -mod=readonly -v -count=1 .)
python3 -m scripts.run_cve_reintro . --spec artifacts/cve_reintro_spec.json --pretty
python3 -m scripts.trust_audit --self-test --pretty
python3 -m scripts.trust_audit boundary . --pretty
python3 scripts/verify_all.py --strict --pretty
uv run --no-project --with pytest --with pyyaml pytest tests/ -v -p no:cacheprovider
uv run --no-project --with ruff ruff check --no-cache scripts/ tests/
```

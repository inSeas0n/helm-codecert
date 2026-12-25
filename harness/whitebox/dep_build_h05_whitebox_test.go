//go:build helm_whitebox

package cmd

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"sigs.k8s.io/yaml"

	"helm.sh/helm/v4/internal/resolver"
	chart "helm.sh/helm/v4/pkg/chart/v2"
	"helm.sh/helm/v4/pkg/provenance"
)

type wbH05GoldenFile struct {
	Vectors []struct {
		ID         string          `json:"id"`
		BugID      string          `json:"bug_id"`
		Layer      string          `json:"layer"`
		ExpectedOK bool            `json:"expected_ok"`
		Params     json.RawMessage `json:"params"`
	} `json:"vectors"`
}

type wbH05ParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

func wbH05MakeChartTgz(t *testing.T, name, ver string) ([]byte, []byte) {
	t.Helper()
	meta := []byte(fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\n", name, ver))
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	hdr := &tar.Header{
		Name: name + "/Chart.yaml",
		Mode: 0o644,
		Size: int64(len(meta)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(meta); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes(), meta
}

func wbH05RunDepBuild(t *testing.T, ent *openpgp.Entity, keyringPath string, verifyFlag, provPresent, sigValid bool, ver string) error {
	t.Helper()
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	depName := "depchart"
	tgzBytes, metaBytes := wbH05MakeChartTgz(t, depName, ver)
	tgzFile := fmt.Sprintf("%s-%s.tgz", depName, ver)
	sum := sha256.Sum256(tgzBytes)
	digHex := hex.EncodeToString(sum[:])

	var provBytes []byte
	if provPresent {
		sig := &provenance.Signatory{Entity: ent}
		signed, err := sig.ClearSign(tgzBytes, tgzFile, metaBytes)
		if err != nil {
			t.Fatalf("ClearSign depchart: %v", err)
		}
		if !sigValid {
			signed = strings.Replace(signed, depName, "corrupted-dep", 1)
		}
		provBytes = []byte(signed)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + tgzFile:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(tgzBytes)
		case "/" + tgzFile + ".prov":
			if !provPresent {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(provBytes)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	work := t.TempDir()
	repoCfg := filepath.Join(work, "repositories.yaml")
	repoCache := filepath.Join(work, "repocache")
	contentCache := filepath.Join(work, "contentcache")
	chartDir := filepath.Join(work, "parent")
	if err := os.MkdirAll(repoCache, 0o755); err != nil {
		t.Fatalf("mkdir repocache: %v", err)
	}
	if err := os.MkdirAll(contentCache, 0o755); err != nil {
		t.Fatalf("mkdir contentcache: %v", err)
	}
	if err := os.MkdirAll(chartDir, 0o755); err != nil {
		t.Fatalf("mkdir chartDir: %v", err)
	}

	reposYAML := fmt.Sprintf("apiVersion: \"\"\ngenerated: \"2026-12-25T00:00:00Z\"\nrepositories:\n- name: localrepo\n  url: %s\n", srv.URL)
	if err := os.WriteFile(repoCfg, []byte(reposYAML), 0o644); err != nil {
		t.Fatalf("write repos: %v", err)
	}
	idxYAML := fmt.Sprintf(
		"apiVersion: v1\nentries:\n  %s:\n  - name: %s\n    version: %s\n    digest: %s\n    urls:\n    - %s/%s\ngenerated: \"2026-12-25T00:00:00Z\"\n",
		depName, depName, ver, digHex, srv.URL, tgzFile,
	)
	if err := os.WriteFile(filepath.Join(repoCache, "localrepo-index.yaml"), []byte(idxYAML), 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}

	dep := &chart.Dependency{
		Name:       depName,
		Version:    ver,
		Repository: srv.URL,
	}
	lockDigest, err := resolver.HashReq([]*chart.Dependency{dep}, []*chart.Dependency{dep})
	if err != nil {
		t.Fatalf("HashReq: %v", err)
	}
	parentMeta := &chart.Metadata{
		APIVersion:   chart.APIVersionV2,
		Name:         "parent",
		Version:      "1.0.0",
		Dependencies: []*chart.Dependency{dep},
	}
	parentYAML, err := yaml.Marshal(parentMeta)
	if err != nil {
		t.Fatalf("marshal parent Chart.yaml: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chartDir, "Chart.yaml"), parentYAML, 0o644); err != nil {
		t.Fatalf("write parent Chart.yaml: %v", err)
	}
	lockObj := &chart.Lock{
		Digest:       lockDigest,
		Dependencies: []*chart.Dependency{dep},
	}
	lockYAML, err := yaml.Marshal(lockObj)
	if err != nil {
		t.Fatalf("marshal Chart.lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(chartDir, "Chart.lock"), lockYAML, 0o644); err != nil {
		t.Fatalf("write Chart.lock: %v", err)
	}

	origRepoCfg := settings.RepositoryConfig
	origRepoCache := settings.RepositoryCache
	origContentCache := settings.ContentCache
	settings.RepositoryConfig = repoCfg
	settings.RepositoryCache = repoCache
	settings.ContentCache = contentCache
	defer func() {
		settings.RepositoryConfig = origRepoCfg
		settings.RepositoryCache = origRepoCache
		settings.ContentCache = origContentCache
	}()

	var out bytes.Buffer
	cmd := newDependencyBuildCmd(&out)
	args := []string{chartDir, "--skip-refresh"}
	if verifyFlag {
		args = append(args, "--verify", "--keyring", keyringPath)
	}
	cmd.SetArgs(args)
	return cmd.Execute()
}

func wbH05CreateKeyring(t *testing.T) (*openpgp.Entity, string) {
	t.Helper()
	ent, err := openpgp.NewEntity("HelmCodeCert DepTest", "test", "deptest@helmcodecert.invalid", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity: %v", err)
	}
	var pubBuf bytes.Buffer
	if err := ent.Serialize(&pubBuf); err != nil {
		t.Fatalf("serialize key: %v", err)
	}
	kr := filepath.Join(t.TempDir(), "pubring.gpg")
	if err := os.WriteFile(kr, pubBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}
	return ent, kr
}

func TestWhiteboxH05_Parity(t *testing.T) {
	gp := os.Getenv("HELM_CODECERT_GOLDEN_JSON")
	if gp == "" {
		t.Fatal("HELM_CODECERT_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf wbH05GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	ent, kr := wbH05CreateKeyring(t)
	var rows []wbH05ParityRow

	for _, vec := range gf.Vectors {
		if vec.Layer != "1B_whitebox_dep_build" {
			continue
		}
		var p struct {
			VerifyFlag   bool   `json:"verify_flag"`
			ProvPresent  bool   `json:"prov_present"`
			SigValid     bool   `json:"sig_valid"`
			ChartVersion string `json:"chart_version"`
		}
		if err := json.Unmarshal(vec.Params, &p); err != nil {
			t.Fatalf("%s unmarshal params: %v", vec.ID, err)
		}
		err := wbH05RunDepBuild(t, ent, kr, p.VerifyFlag, p.ProvPresent, p.SigValid, p.ChartVersion)
		goOK := (err == nil)
		leanBit := 0
		if vec.ExpectedOK {
			leanBit = 1
		}
		goBit := 0
		if goOK {
			goBit = 1
		}
		agreed := leanBit == goBit
		rows = append(rows, wbH05ParityRow{
			ID:      vec.ID,
			BugID:   vec.BugID,
			Layer:   vec.Layer,
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
		})
		if !agreed {
			t.Errorf("H05 PARITY MISMATCH %s: lean=%d go=%d err=%v", vec.ID, leanBit, goBit, err)
		}
	}

	if len(rows) != 20 {
		t.Fatalf("expected 20 H05 vectors, got %d", len(rows))
	}
	if outPath := os.Getenv("HELM_CODECERT_WB_PARITY_OUT"); outPath != "" {
		b, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			t.Fatalf("marshal rows: %v", err)
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0o644); err != nil {
			t.Fatalf("write wb parity: %v", err)
		}
	}
}

// TestWhiteboxH05_DepBuildVerifyWarnOnly detects GHSA-pc4m-vgvp-h97q regression.
func TestWhiteboxH05_DepBuildVerifyWarnOnly(t *testing.T) {
	ent, kr := wbH05CreateKeyring(t)
	if err := wbH05RunDepBuild(t, ent, kr, true, false, false, "0.9.0"); err == nil {
		t.Fatalf("WITNESS_H05_DEP_BUILD_VERIFY_WARN_ONLY: helm dependency build --verify succeeded with missing .prov")
	}
}

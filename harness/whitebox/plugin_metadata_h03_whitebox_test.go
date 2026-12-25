//go:build helm_whitebox

package helmcodecert_wb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"strings"
	"testing"

	v3util "helm.sh/helm/v4/internal/chart/v3/util"
	"helm.sh/helm/v4/internal/plugin"
	"helm.sh/helm/v4/internal/plugin/schema"
)

type wbH03GoldenFile struct {
	Vectors []struct {
		ID         string          `json:"id"`
		BugID      string          `json:"bug_id"`
		Layer      string          `json:"layer"`
		ExpectedOK bool            `json:"expected_ok"`
		Params     json.RawMessage `json:"params"`
	} `json:"vectors"`
}

type wbH03ParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

func TestWhiteboxH03_Parity(t *testing.T) {
	gp := os.Getenv("HELM_CODECERT_GOLDEN_JSON")
	if gp == "" {
		t.Fatal("HELM_CODECERT_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf wbH03GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	var rows []wbH03ParityRow
	for _, vec := range gf.Vectors {
		if vec.Layer != "1B_whitebox_plugin_metadata" {
			continue
		}
		var p struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		}
		if err := json.Unmarshal(vec.Params, &p); err != nil {
			t.Fatalf("%s unmarshal params: %v", vec.ID, err)
		}
		mv1 := &plugin.MetadataV1{
			APIVersion: "v1",
			Name:       "demo-plugin",
			Type:       "cli/v1",
			Runtime:    "subprocess",
			Version:    p.Value,
		}
		err := mv1.Validate()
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
		rows = append(rows, wbH03ParityRow{
			ID:      vec.ID,
			BugID:   vec.BugID,
			Layer:   vec.Layer,
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
		})
		if !agreed {
			t.Errorf("H03 PLUGIN PARITY MISMATCH %s (%q): lean=%d go=%d err=%v", vec.ID, p.Value, leanBit, goBit, err)
		}
	}

	if len(rows) != 10 {
		t.Fatalf("expected 10 H03 plugin metadata vectors, got %d", len(rows))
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

// TestWhiteboxH03_PluginVersionTraversal detects CVE-2026-35204 (MetadataV1 & Metadata) and CVE-2026-35206 (v3 Expand) regressions.
func TestWhiteboxH03_PluginVersionTraversal(t *testing.T) {
	var violations []string

	mv1 := &plugin.MetadataV1{
		APIVersion: "v1",
		Name:       "demo-plugin",
		Type:       "cli/v1",
		Runtime:    "subprocess",
		Version:    "../../pwn",
	}
	if err := mv1.Validate(); err == nil {
		violations = append(violations, "metadata_v1_accepted_traversal")
	}

	m := plugin.Metadata{
		APIVersion:    "legacy",
		Name:          "demo-plugin",
		Type:          "cli/v1",
		Runtime:       "subprocess",
		Version:       "../../pwn",
		Config:        &schema.ConfigCLIV1{},
		RuntimeConfig: &plugin.RuntimeConfigSubprocess{},
	}
	if err := m.Validate(); err == nil {
		violations = append(violations, "metadata_legacy_accepted_traversal")
	}

	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	yamlData := []byte("apiVersion: v3\nname: \".\"\nversion: 0.1.0\n")
	if err := tw.WriteHeader(&tar.Header{Name: "evil/Chart.yaml", Mode: 0o644, Size: int64(len(yamlData))}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write(yamlData); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	if err := v3util.Expand(t.TempDir(), bytes.NewReader(buf.Bytes())); err == nil {
		violations = append(violations, "chart_v3_expand_accepted_dot_segment")
	}

	if len(violations) > 0 {
		t.Fatalf("WITNESS_H03_PATH_TRAVERSAL_OR_DOT_COLLAPSE (%d/3 whitebox clauses violated): %s",
			len(violations), strings.Join(violations, "; "))
	}
}

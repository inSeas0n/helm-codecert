//go:build helm_whitebox

package helmcodecert_wb

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"

	"helm.sh/helm/v4/internal/plugin/installer"
	"helm.sh/helm/v4/pkg/provenance"
)

type wbH01GoldenFile struct {
	Vectors []struct {
		ID         string          `json:"id"`
		BugID      string          `json:"bug_id"`
		Layer      string          `json:"layer"`
		ExpectedOK bool            `json:"expected_ok"`
		Params     json.RawMessage `json:"params"`
	} `json:"vectors"`
}

type wbH01ParityRow struct {
	ID      string `json:"id"`
	BugID   string `json:"bug_id"`
	Layer   string `json:"layer"`
	LeanBit int    `json:"lean_bit"`
	GoBit   int    `json:"go_bit"`
	Agreed  bool   `json:"agreed"`
}

type wbMockPluginInstaller struct {
	destPath    string
	archiveData []byte
	provData    []byte
	filename    string
	installed   bool
}

func (m *wbMockPluginInstaller) Install() error {
	m.installed = true
	return nil
}

func (m *wbMockPluginInstaller) Path() string {
	return m.destPath
}

func (m *wbMockPluginInstaller) Update() error {
	return nil
}

func (m *wbMockPluginInstaller) SupportsVerification() bool {
	return true
}

func (m *wbMockPluginInstaller) GetVerificationData() ([]byte, []byte, string, error) {
	return m.archiveData, m.provData, m.filename, nil
}

func wbCreateEphemeralPGP(t *testing.T) (*openpgp.Entity, string) {
	t.Helper()
	ent, err := openpgp.NewEntity("HelmCodeCert Ephemeral", "test", "ephemeral@helmcodecert.invalid", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity: %v", err)
	}
	var pubBuf bytes.Buffer
	if err := ent.Serialize(&pubBuf); err != nil {
		t.Fatalf("serialize public key: %v", err)
	}
	keyringPath := filepath.Join(t.TempDir(), "pubring.gpg")
	if err := os.WriteFile(keyringPath, pubBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write keyring: %v", err)
	}
	return ent, keyringPath
}

func wbSignPlugin(t *testing.T, ent *openpgp.Entity, data []byte, filename string) []byte {
	t.Helper()
	sig := &provenance.Signatory{Entity: ent}
	meta := []byte("apiVersion: v1\nname: demo-plugin\nversion: 1.0.0\n")
	signed, err := sig.ClearSign(data, filename, meta)
	if err != nil {
		t.Fatalf("ClearSign: %v", err)
	}
	return []byte(signed)
}

func TestWhiteboxH01_Parity(t *testing.T) {
	gp := os.Getenv("HELM_CODECERT_GOLDEN_JSON")
	if gp == "" {
		t.Fatal("HELM_CODECERT_GOLDEN_JSON not set")
	}
	raw, err := os.ReadFile(gp)
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var gf wbH01GoldenFile
	if err := json.Unmarshal(raw, &gf); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	ent, keyringPath := wbCreateEphemeralPGP(t)
	var rows []wbH01ParityRow

	for _, vec := range gf.Vectors {
		if vec.Layer != "1B_whitebox_plugin_installer" {
			continue
		}
		var p struct {
			VerifyReq        bool   `json:"verify_req"`
			ProvPresent      bool   `json:"prov_present"`
			SigValid         bool   `json:"sig_valid"`
			PayloadASCII     string `json:"payload_ascii"`
			ProvPayloadASCII string `json:"prov_payload_ascii"`
		}
		if err := json.Unmarshal(vec.Params, &p); err != nil {
			t.Fatalf("%s unmarshal params: %v", vec.ID, err)
		}

		var provBytes []byte
		if p.ProvPresent {
			provBytes = wbSignPlugin(t, ent, []byte(p.ProvPayloadASCII), "demo-plugin.tgz")
			if !p.SigValid {
				provBytes = []byte(strings.Replace(string(provBytes), "demo-plugin", "tampered-plugin", 1))
			}
		}

		inst := &wbMockPluginInstaller{
			destPath:    filepath.Join(t.TempDir(), "plugins", vec.ID),
			archiveData: []byte(p.PayloadASCII),
			provData:    provBytes,
			filename:    "demo-plugin.tgz",
		}
		_, err := installer.InstallWithOptions(inst, installer.Options{Verify: p.VerifyReq, Keyring: keyringPath})
		goOK := (err == nil) && inst.installed
		leanBit := 0
		if vec.ExpectedOK {
			leanBit = 1
		}
		goBit := 0
		if goOK {
			goBit = 1
		}
		agreed := leanBit == goBit
		rows = append(rows, wbH01ParityRow{
			ID:      vec.ID,
			BugID:   vec.BugID,
			Layer:   vec.Layer,
			LeanBit: leanBit,
			GoBit:   goBit,
			Agreed:  agreed,
		})
		if !agreed {
			t.Errorf("H01 PARITY MISMATCH %s: lean=%d go=%d err=%v", vec.ID, leanBit, goBit, err)
		}
	}

	if len(rows) != 20 {
		t.Fatalf("expected 20 H01 vectors, got %d", len(rows))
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

// TestWhiteboxH01_PluginProvBypass detects CVE-2026-35205 regression.
func TestWhiteboxH01_PluginProvBypass(t *testing.T) {
	_, keyringPath := wbCreateEphemeralPGP(t)
	inst := &wbMockPluginInstaller{
		destPath:    filepath.Join(t.TempDir(), "plugins", "unsigned-plugin"),
		archiveData: []byte("UNSIGNED_TARBALL_BYTES"),
		provData:    nil,
		filename:    "unsigned-plugin.tgz",
	}
	_, err := installer.InstallWithOptions(inst, installer.Options{Verify: true, Keyring: keyringPath})
	if err == nil || inst.installed {
		t.Fatalf("WITNESS_H01_PLUGIN_PROV_FAIL_OPEN: InstallWithOptions installed unsigned plugin without .prov (err=%v, installed=%v)", err, inst.installed)
	}
}

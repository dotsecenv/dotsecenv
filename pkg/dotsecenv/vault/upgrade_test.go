package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateHeaderMarker(t *testing.T) {
	tests := []struct {
		name    string
		marker  string
		wantErr bool
	}{
		{
			name:    "valid marker",
			marker:  "# === VAULT HEADER ===",
			wantErr: false,
		},
		{
			name:    "the 0.3.3 marker",
			marker:  "# === VAULT HEADER v1 ===",
			wantErr: true,
		},
		{
			name:    "invalid - non-numeric version",
			marker:  "# === VAULT HEADER vABC ===",
			wantErr: true,
		},
		{
			name:    "invalid - missing version number",
			marker:  "# === VAULT HEADER v ===",
			wantErr: true,
		},
		{
			name:    "invalid marker",
			marker:  "not a valid marker",
			wantErr: true,
		},
		{
			name:    "empty marker",
			marker:  "",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateHeaderMarker(tt.marker)
			if (err != nil) != tt.wantErr {
				t.Errorf("ValidateHeaderMarker() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDetectVersionFromJSON(t *testing.T) {
	tests := []struct {
		name        string
		json        string
		wantVersion int
		wantErr     bool
	}{
		{
			name:        "v1 json - version first",
			json:        `{"version":1,"identities":[]}`,
			wantVersion: 1,
			wantErr:     false,
		},
		{
			name:        "v2 json - version first",
			json:        `{"version":2,"identities":{}}`,
			wantVersion: 2,
			wantErr:     false,
		},
		{
			name:        "version not first - fallback",
			json:        `{"identities":[],"version":1}`,
			wantVersion: 1,
			wantErr:     false,
		},
		{
			name:        "version with whitespace after colon",
			json:        `{"version": 2,"identities":{}}`,
			wantVersion: 2,
			wantErr:     false,
		},
		{
			name:        "version field missing",
			json:        `{"identities":[]}`,
			wantVersion: 0,
			wantErr:     true,
		},
		{
			name:        "version is string - rejected",
			json:        `{"version":"1","identities":[]}`,
			wantVersion: 0,
			wantErr:     true,
		},
		{
			name:        "too short",
			json:        `{"v":1}`,
			wantVersion: 0,
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := detectVersionFromJSON([]byte(tt.json))
			if (err != nil) != tt.wantErr {
				t.Errorf("detectVersionFromJSON() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.wantVersion {
				t.Errorf("detectVersionFromJSON() = %v, want %v", got, tt.wantVersion)
			}
		})
	}
}

func TestMarshalHeaderV2(t *testing.T) {
	h := &Header{
		Version: 2,
		Identities: map[string]int{
			"FP1": 4,
			"FP2": 5,
		},
		Secrets: map[string]SecretIndex{
			"SEC1": {Definition: 6, Values: []int{7}},
		},
	}

	data, err := MarshalHeaderV2(h)
	if err != nil {
		t.Fatalf("MarshalHeaderV2 failed: %v", err)
	}

	// V2 format should have identities as dict
	str := string(data)
	if !strings.Contains(str, `"identities":{`) {
		t.Errorf("expected dict format for identities in v2, got: %s", str)
	}
	if strings.Contains(str, `"identities":[`) {
		t.Errorf("v2 should not have array format for identities, got: %s", str)
	}
}

func TestUnmarshalHeaderV2(t *testing.T) {
	// V2 format with dict
	data := []byte(`{"version":2,"identities":{"FP1":4,"FP2":5},"secrets":{"SEC1":{"secret":6,"values":[7]}}}`)

	h, err := UnmarshalHeaderV2(data)
	if err != nil {
		t.Fatalf("UnmarshalHeaderV2 failed: %v", err)
	}

	if h.Version != 2 {
		t.Errorf("expected version 2, got %d", h.Version)
	}
	if len(h.Identities) != 2 {
		t.Errorf("expected 2 identities, got %d", len(h.Identities))
	}
	if h.Identities["FP1"] != 4 {
		t.Errorf("expected FP1 at line 4, got %d", h.Identities["FP1"])
	}
}

func TestDetectVaultVersion(t *testing.T) {
	// Test with v2 fixture
	v2Path := filepath.Join("testdata", "vault_v2.jsonl")
	version, err := DetectVaultVersion(v2Path)
	if err != nil {
		t.Fatalf("DetectVaultVersion(v2) failed: %v", err)
	}
	if version != 2 {
		t.Errorf("expected version 2 for v2 vault, got %d", version)
	}

	// Test with non-existent file
	version, err = DetectVaultVersion("/nonexistent/vault")
	if err != nil {
		t.Fatalf("DetectVaultVersion(nonexistent) should not error: %v", err)
	}
	if version != 0 {
		t.Errorf("expected version 0 for non-existent vault, got %d", version)
	}
}

func TestReadV2Vault(t *testing.T) {
	// Copy v2 fixture to temp dir
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault")

	v2Data, err := os.ReadFile(filepath.Join("testdata", "vault_v2.jsonl"))
	if err != nil {
		t.Fatalf("failed to read v2 fixture: %v", err)
	}
	if err := os.WriteFile(vaultPath, v2Data, 0600); err != nil {
		t.Fatalf("failed to write vault: %v", err)
	}

	// Read with Reader
	r, err := NewReader(vaultPath)
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}

	if r.Version() != 2 {
		t.Errorf("expected version 2, got %d", r.Version())
	}

	fps := r.ListIdentityFingerprints()
	if len(fps) != 2 {
		t.Errorf("expected 2 fingerprints, got %d", len(fps))
	}
}

func TestNewVaultUsesLatestVersion(t *testing.T) {
	tmpDir := t.TempDir()
	vaultPath := filepath.Join(tmpDir, "vault")

	// Create new vault
	w, err := NewWriter(vaultPath)
	if err != nil {
		t.Fatalf("NewWriter failed: %v", err)
	}

	if w.Version() != LatestFormatVersion {
		t.Errorf("new vault should use latest version %d, got %d",
			LatestFormatVersion, w.Version())
	}

	// Verify file on disk
	data, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatalf("failed to read vault: %v", err)
	}

	if !strings.HasPrefix(string(data), HeaderMarker) {
		t.Errorf("new vault should have marker %q, got: %s", HeaderMarker, string(data[:50]))
	}
}

// A format 1 vault is refused in both shapes it has on disk, and the refusal
// names the upgrade file.
func TestFormat1Refused(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "vault_v1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	oldMarker := strings.Replace(string(fixture), HeaderMarker, "# === VAULT HEADER v1 ===", 1)

	for name, content := range map[string]string{"current marker": string(fixture), "0.3.3 marker": oldMarker} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "vault")
			if err := os.WriteFile(path, []byte(content), 0600); err != nil {
				t.Fatal(err)
			}

			if _, err := DetectVaultVersion(path); !errors.Is(err, ErrFormat1) {
				t.Errorf("DetectVaultVersion: got %v, want ErrFormat1", err)
			}

			m := NewManager(path)
			err := m.OpenAndLock()
			if err == nil {
				_ = m.Unlock()
			}
			if !errors.Is(err, ErrFormat1) {
				t.Fatalf("OpenAndLock: got %v, want ErrFormat1", err)
			}
			if !strings.Contains(err.Error(), ".releasetools/mind-the-diff/0.15.0.md") {
				t.Errorf("the refusal should name the upgrade file, got: %v", err)
			}
			after, _ := os.ReadFile(path)
			if string(after) != content {
				t.Error("opening a format 1 vault rewrote it")
			}
		})
	}

	header := strings.Split(string(fixture), "\n")[1]
	if _, err := UnmarshalHeader([]byte(header)); !errors.Is(err, ErrFormat1) {
		t.Errorf("UnmarshalHeader: got %v, want ErrFormat1", err)
	}
}

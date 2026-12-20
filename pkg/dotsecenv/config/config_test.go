package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if len(cfg.ApprovedAlgorithms) == 0 {
		t.Error("DefaultConfig should have approved algorithms")
	}

	// Verify FIPS-compliant minimums
	for _, algo := range cfg.ApprovedAlgorithms {
		switch algo.Algo {
		case "RSA":
			t.Errorf("DefaultConfig should not approve RSA (legacy; PKCS #1 v1.5 encryption)")
		case "ECC":
			if algo.MinBits < 384 {
				t.Errorf("ECC min bits should be >= 384 (FIPS 186-5), got %d", algo.MinBits)
			}
		case "EdDSA":
			if algo.MinBits < 255 {
				t.Errorf("EdDSA min bits should be >= 255 (Ed25519), got %d", algo.MinBits)
			}
		}
	}

	// Verify required algorithms are present
	algoMap := make(map[string]bool)
	for _, algo := range cfg.ApprovedAlgorithms {
		algoMap[algo.Algo] = true
	}

	for _, required := range []string{"ECC", "EdDSA"} {
		if !algoMap[required] {
			t.Errorf("DefaultConfig missing required algorithm: %s", required)
		}
	}
}

func TestIsAlgorithmAllowed(t *testing.T) {
	cfg := DefaultConfig()

	tests := []struct {
		name    string
		algo    string
		bits    int
		allowed bool
	}{
		// RSA: not in the defaults at any size (legacy)
		{"RSA-4096", "RSA", 4096, false},
		{"RSA-3072", "RSA", 3072, false},
		{"RSA-2048", "RSA", 2048, false},
		{"RSA-1024", "RSA", 1024, false},
		// ECC: P-384 and P-521 only (FIPS 186-5)
		{"ECC P-521", "ECC P-521", 521, true},
		{"ECC P-384", "ECC P-384", 384, true},
		{"ECC P-256", "ECC P-256", 256, false}, // Excluded for FIPS compliance
		{"ECC Unknown", "ECC Unknown", 256, false},
		// EdDSA: Ed25519 and Ed448
		{"EdDSA Ed25519", "EdDSA Ed25519", 255, true},
		{"EdDSA Ed448", "EdDSA Ed448", 448, true},
		{"Unknown", "Unknown", 1024, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cfg.IsAlgorithmAllowed(tt.algo, tt.bits); got != tt.allowed {
				t.Errorf("IsAlgorithmAllowed(%q, %d) = %v, want %v", tt.algo, tt.bits, got, tt.allowed)
			}
		})
	}
}

func TestConfigLoadSave(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "config_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	cfgPath := filepath.Join(tempDir, "config.yaml")
	cfg := DefaultConfig()
	// Hand-construct a Login literal: this test exercises YAML round-trip,
	// not signature crypto, so importing gpg here would invert package layering.
	// Truncate AddedAt to seconds — YAML round-trip drops monotonic/nanos.
	cfg.Login = &Login{
		Fingerprint: "test-fingerprint",
		AddedAt:     time.Now().UTC().Truncate(time.Second),
		Hash:        "abc",
		Signature:   "sig",
	}
	cfg.Vault = []string{"/path/to/vault"}

	if err := Save(cfgPath, cfg); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loadedCfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	if loadedCfg.Login == nil {
		t.Fatal("expected Login to be present after round-trip")
	}
	if loadedCfg.Login.Fingerprint != cfg.Login.Fingerprint {
		t.Errorf("expected fingerprint %s, got %s", cfg.Login.Fingerprint, loadedCfg.Login.Fingerprint)
	}
	if !loadedCfg.Login.AddedAt.Equal(cfg.Login.AddedAt) {
		t.Errorf("expected AddedAt %s, got %s", cfg.Login.AddedAt, loadedCfg.Login.AddedAt)
	}
	if loadedCfg.Login.Hash != cfg.Login.Hash {
		t.Errorf("expected hash %s, got %s", cfg.Login.Hash, loadedCfg.Login.Hash)
	}
	if loadedCfg.Login.Signature != cfg.Login.Signature {
		t.Errorf("expected signature %s, got %s", cfg.Login.Signature, loadedCfg.Login.Signature)
	}
	if len(loadedCfg.Vault) != len(cfg.Vault) || loadedCfg.Vault[0] != cfg.Vault[0] {
		t.Errorf("vault paths mismatch")
	}
}

// TestLoad_StrayFingerprintFieldIsIgnored guards the post-cleanup contract:
// an old config that still carries a top-level `fingerprint:` key must load
// without error. yaml.v3 silently drops unknown keys, so the deprecated value
// is discarded and the config loads as if the field were absent. Identity is
// resolved exclusively from the signed `login:` section.
func TestLoad_StrayFingerprintFieldIsIgnored(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "config_stray_fingerprint_test")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(tempDir) }()

	cfgPath := filepath.Join(tempDir, "stray.yaml")
	body := []byte(`
approved_algorithms:
  - algo: RSA
    min_bits: 2048
fingerprint: ABC123DEF456
vault:
  - /tmp/v
`)
	if err := os.WriteFile(cfgPath, body, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.Login != nil {
		t.Errorf("stray fingerprint must not populate Login: got %+v", cfg.Login)
	}
	if len(cfg.Vault) != 1 || cfg.Vault[0] != "/tmp/v" {
		t.Errorf("vault entries lost during load: %v", cfg.Vault)
	}
}

func TestUnmarshalYAML_Error(t *testing.T) {
	badYAML := `
vault:
  nested: value
`
	var cfg Config
	err := yaml.Unmarshal([]byte(badYAML), &cfg)
	if err == nil {
		t.Fatal("expected error unmarshaling bad YAML")
	}

	if !strings.Contains(err.Error(), "invalid vault configuration") {
		t.Errorf("expected custom error message, got: %v", err)
	}
}

// Encryption subkeys are checked too: X25519 and X448 count as the Ed25519
// and Ed448 curves, and ML-KEM is its own family listed by parameter set.
func TestIsAlgorithmAllowed_EncryptionSubkeys(t *testing.T) {
	def := DefaultConfig()
	ed448Only := Config{ApprovedAlgorithms: []ApprovedAlgorithm{{Algo: "EdDSA", Curves: []string{"Ed448"}, MinBits: 255}}}
	strictMLKEM := Config{ApprovedAlgorithms: []ApprovedAlgorithm{{Algo: "ML-KEM", Curves: []string{"ML-KEM-768+X25519"}, MinBits: 1024}}}
	noMLKEM := Config{ApprovedAlgorithms: def.ApprovedAlgorithms[:2]}

	tests := []struct {
		name string
		cfg  Config
		algo string
		bits int
		want bool
	}{
		{"X25519 under default Ed25519", def, "X25519", 256, true},
		{"X448 under default Ed448", def, "X448", 448, true},
		{"X25519 needs Ed25519", ed448Only, "X25519", 256, false},
		{"ML-KEM-768 in default", def, "ML-KEM-768+X25519", 768, true},
		{"ML-KEM-1024 not in default", def, "ML-KEM-1024+X448", 1024, false},
		{"ML-KEM below min_bits", strictMLKEM, "ML-KEM-768+X25519", 768, false},
		{"ML-KEM without an entry", noMLKEM, "ML-KEM-768+X25519", 768, false},
		{"ECDH P-384 subkey under ECC", def, "ECC P-384", 384, true},
	}
	for _, tt := range tests {
		if got := tt.cfg.IsAlgorithmAllowed(tt.algo, tt.bits); got != tt.want {
			t.Errorf("%s: IsAlgorithmAllowed(%q, %d) = %v, want %v", tt.name, tt.algo, tt.bits, got, tt.want)
		}
	}
}

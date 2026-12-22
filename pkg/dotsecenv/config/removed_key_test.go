package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The behavior block is shared by the config and by policy fragments, so the
// removed key is refused at this one decoder.
func TestRemovedUpgradeKey(t *testing.T) {
	var b BehaviorConfig
	err := yaml.Unmarshal([]byte("require_explicit_vault_upgrade: true\nrestrict_to_configured_vaults: true\n"), &b)
	if !errors.Is(err, ErrRemovedUpgradeKey) {
		t.Fatalf("true: got %v, want ErrRemovedUpgradeKey", err)
	}
	if !strings.Contains(err.Error(), ".releasetools/mind-the-diff/0.15.0.md") {
		t.Errorf("the refusal should name the upgrade file, got: %v", err)
	}

	b = BehaviorConfig{}
	if err := yaml.Unmarshal([]byte("require_explicit_vault_upgrade: false\nrestrict_to_configured_vaults: true\npost_quantum_encryption: warn\n"), &b); err != nil {
		t.Fatalf("false: %v", err)
	}
	if b.RestrictToConfiguredVaults == nil || !*b.RestrictToConfiguredVaults || b.PostQuantumEncryption != PostQuantumWarn {
		t.Errorf("the other keys must still decode, got %+v", b)
	}

	// A config that held the key at false loses the line when it is saved.
	path := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(path, []byte("approved_algorithms: []\nvault: []\nbehavior:\n  require_explicit_vault_upgrade: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	saved, _ := os.ReadFile(path)
	if strings.Contains(string(saved), "require_explicit_vault_upgrade") {
		t.Errorf("Save wrote the removed key back:\n%s", saved)
	}
}

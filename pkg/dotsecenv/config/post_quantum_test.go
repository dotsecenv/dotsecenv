package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPostQuantumLevel_Parse(t *testing.T) {
	tests := []struct {
		yaml string
		want PostQuantumLevel
	}{
		{"behavior: {}\n", PostQuantumOff},
		{"behavior:\n  post_quantum_encryption: off\n", PostQuantumOff},
		{"behavior:\n  post_quantum_encryption: \"off\"\n", PostQuantumOff},
		{"behavior:\n  post_quantum_encryption: warn\n", PostQuantumWarn},
		{"behavior:\n  post_quantum_encryption: require\n", PostQuantumRequire},
	}
	for _, tt := range tests {
		var cfg Config
		if err := yaml.Unmarshal([]byte(tt.yaml), &cfg); err != nil {
			t.Errorf("%q: unexpected error: %v", tt.yaml, err)
			continue
		}
		if got := cfg.PostQuantumEncryption(); got != tt.want {
			t.Errorf("%q: PostQuantumEncryption() = %q, want %q", tt.yaml, got, tt.want)
		}
	}
}

func TestPostQuantumLevel_RejectsUnknownValue(t *testing.T) {
	for _, value := range []string{"required", "true", "on", "WARN", "1"} {
		var cfg Config
		err := yaml.Unmarshal([]byte("behavior:\n  post_quantum_encryption: "+value+"\n"), &cfg)
		if err == nil {
			t.Errorf("value %q: expected an error", value)
			continue
		}
		if !strings.Contains(err.Error(), "off, warn or require") {
			t.Errorf("value %q: error should list the valid values, got: %v", value, err)
		}
	}
}

func TestStricterPostQuantum(t *testing.T) {
	tests := []struct{ a, b, want PostQuantumLevel }{
		{"", "", ""},
		{"", PostQuantumOff, PostQuantumOff},
		{PostQuantumOff, PostQuantumWarn, PostQuantumWarn},
		{PostQuantumRequire, PostQuantumWarn, PostQuantumRequire},
		{PostQuantumWarn, PostQuantumRequire, PostQuantumRequire},
		{PostQuantumWarn, "", PostQuantumWarn},
	}
	for _, tt := range tests {
		if got := StricterPostQuantum(tt.a, tt.b); got != tt.want {
			t.Errorf("StricterPostQuantum(%q, %q) = %q, want %q", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestPostQuantumLevel_SaveRoundTrip(t *testing.T) {
	cfg := Config{Behavior: BehaviorConfig{PostQuantumEncryption: PostQuantumOff}}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := yaml.Unmarshal(data, &back); err != nil {
		t.Fatalf("round trip of %q failed: %v", data, err)
	}
	if back.Behavior.PostQuantumEncryption != PostQuantumOff {
		t.Errorf("round trip lost the value: %q", data)
	}
}

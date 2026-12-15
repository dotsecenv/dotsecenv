package cli

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/gpg"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/output"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/vault"
)

func TestCheckPostQuantumGPG(t *testing.T) {
	tests := []struct {
		name      string
		level     config.PostQuantumLevel
		supported bool
		wantWarn  bool
		wantErr   bool
	}{
		{"off ignores an old gpg", config.PostQuantumOff, false, false, false},
		{"unset ignores an old gpg", "", false, false, false},
		{"warn on an old gpg", config.PostQuantumWarn, false, true, false},
		{"require refuses an old gpg", config.PostQuantumRequire, false, false, true},
		{"warn accepts a new gpg", config.PostQuantumWarn, true, false, false},
		{"require accepts a new gpg", config.PostQuantumRequire, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			out := output.NewHandler(&bytes.Buffer{}, &stderr)
			err := checkPostQuantumGPG(tt.level, tt.supported, out)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && (err.ExitCode != ExitGPGError || !strings.Contains(err.Message, "2.5.25")) {
				t.Errorf("error should be a GPG error naming the minimum version, got %d %q", err.ExitCode, err.Message)
			}
			if gotWarn := strings.Contains(stderr.String(), "2.5.25"); gotWarn != tt.wantWarn {
				t.Errorf("warning printed = %v, want %v (stderr %q)", gotWarn, tt.wantWarn, stderr.String())
			}
		})
	}
}

func TestCheckPostQuantumIdentity(t *testing.T) {
	const fp = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	classical := &gpg.KeyInfo{Fingerprint: fp, CanEncrypt: true}
	postQuantum := &gpg.KeyInfo{Fingerprint: fp, CanEncrypt: true, HasPostQuantumSubkey: true}

	tests := []struct {
		name     string
		level    config.PostQuantumLevel
		info     *gpg.KeyInfo
		wantWarn bool
		wantErr  bool
	}{
		{"off accepts a classical key", config.PostQuantumOff, classical, false, false},
		{"warn on a classical key", config.PostQuantumWarn, classical, true, false},
		{"require refuses a classical key", config.PostQuantumRequire, classical, false, true},
		{"warn accepts a post-quantum key", config.PostQuantumWarn, postQuantum, false, false},
		{"require accepts a post-quantum key", config.PostQuantumRequire, postQuantum, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			out := output.NewHandler(&bytes.Buffer{}, &stderr)
			err := checkPostQuantumIdentity(tt.level, tt.info, out)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && (err.ExitCode != ExitAlgorithmNotAllowed || !strings.Contains(err.Message, fp)) {
				t.Errorf("error should name the key and use ExitAlgorithmNotAllowed, got %d %q", err.ExitCode, err.Message)
			}
			if gotWarn := strings.Contains(stderr.String(), fp); gotWarn != tt.wantWarn {
				t.Errorf("warning printed = %v, want %v (stderr %q)", gotWarn, tt.wantWarn, stderr.String())
			}
		})
	}
}

// encryptedTestValue encrypts to a fresh key and returns the value as a vault stores
// it. The key has a classical subkey, or only a post-quantum one.
func encryptedTestValue(t *testing.T, postQuantum bool) string {
	t.Helper()
	entity, err := openpgp.NewEntity("Test", "", "test@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}
	if postQuantum {
		entity.Subkeys = nil
		if err := entity.AddEncryptionSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoMlkem768X25519}); err != nil {
			t.Fatalf("AddEncryptionSubkey: %v", err)
		}
	}
	var public bytes.Buffer
	if err := entity.Serialize(&public); err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	client := &gpg.GPGClient{}
	armored, err := client.EncryptToRecipients([]byte("secret"), []string{base64.StdEncoding.EncodeToString(public.Bytes())}, nil)
	if err != nil {
		t.Fatalf("EncryptToRecipients: %v", err)
	}
	return base64.StdEncoding.EncodeToString([]byte(armored))
}

func TestValueLacksPostQuantum(t *testing.T) {
	tests := []struct {
		name  string
		value vault.SecretValue
		want  bool
	}{
		{"classical value", vault.SecretValue{Value: encryptedTestValue(t, false)}, true},
		{"post-quantum value", vault.SecretValue{Value: encryptedTestValue(t, true)}, false},
		{"deleted value", vault.SecretValue{Deleted: true, Value: encryptedTestValue(t, false)}, false},
		{"empty value", vault.SecretValue{}, false},
		{"unreadable value", vault.SecretValue{Value: "not base64!"}, false},
	}
	for _, tt := range tests {
		if got := valueLacksPostQuantum(&tt.value); got != tt.want {
			t.Errorf("%s: valueLacksPostQuantum = %v, want %v", tt.name, got, tt.want)
		}
	}
}

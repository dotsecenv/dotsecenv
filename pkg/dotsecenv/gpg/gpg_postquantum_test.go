package gpg

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
)

// testKey makes an Ed25519 key with the requested encryption subkeys and
// returns the private key and the base64 public key, as a vault stores it.
func testKey(t *testing.T, email string, classical, postQuantum bool) (*crypto.Key, string) {
	t.Helper()
	entity, err := openpgp.NewEntity("Test", "", email, &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatalf("NewEntity: %v", err)
	}
	if !classical {
		entity.Subkeys = nil // NewEntity adds a classical encryption subkey
	}
	if postQuantum {
		if err := entity.AddEncryptionSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoMlkem768X25519}); err != nil {
			t.Fatalf("AddEncryptionSubkey: %v", err)
		}
	}
	var secret bytes.Buffer
	if err := entity.SerializePrivate(&secret, nil); err != nil {
		t.Fatalf("SerializePrivate: %v", err)
	}
	private, err := crypto.NewKey(secret.Bytes())
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	public, err := private.GetPublicKey()
	if err != nil {
		t.Fatalf("GetPublicKey: %v", err)
	}
	return private, base64.StdEncoding.EncodeToString(public)
}

func TestEncryptionKinds(t *testing.T) {
	tests := []struct {
		name                   string
		classical, postQuantum bool
	}{
		{"classical only", true, false},
		{"post-quantum only", false, true},
		{"both", true, true},
		{"signing only", false, false},
	}
	for _, tt := range tests {
		private, _ := testKey(t, tt.name+"@example.com", tt.classical, tt.postQuantum)
		gotPQ, gotClassical := encryptionKinds(private)
		if gotPQ != tt.postQuantum || gotClassical != tt.classical {
			t.Errorf("%s: encryptionKinds = (pq %v, classical %v), want (pq %v, classical %v)",
				tt.name, gotPQ, gotClassical, tt.postQuantum, tt.classical)
		}
	}
}

func TestEncryptToRecipients_PostQuantumLevels(t *testing.T) {
	bothPriv, both := testKey(t, "both@example.com", true, true)
	pqPriv, pqOnly := testKey(t, "pq@example.com", false, true)
	classicalPriv, classicalOnly := testKey(t, "classical@example.com", true, false)

	tests := []struct {
		name        string
		level       config.PostQuantumLevel
		recipients  []string
		decryptWith *crypto.Key
		wantPQ      bool   // every recipient gets a post-quantum session key
		wantWarning string // substring, "" for none
		wantErr     string // substring, "" for none
	}{
		{"unset, both kinds: classical", "", []string{both}, bothPriv, false, "", ""},
		{"off, both kinds: classical", config.PostQuantumOff, []string{both}, bothPriv, false, "", ""},
		{"off, post-quantum only: post-quantum", config.PostQuantumOff, []string{pqOnly}, pqPriv, true, "", ""},
		{"warn, both kinds: post-quantum", config.PostQuantumWarn, []string{both}, bothPriv, true, "", ""},
		{"warn, classical only: classical with a warning", config.PostQuantumWarn, []string{classicalOnly}, classicalPriv, false, "classical@example.com", ""},
		{"warn, mixed recipients", config.PostQuantumWarn, []string{pqOnly, classicalOnly}, pqPriv, false, "classical@example.com", ""},
		{"require, both kinds: post-quantum", config.PostQuantumRequire, []string{both}, bothPriv, true, "", ""},
		{"require, post-quantum only", config.PostQuantumRequire, []string{pqOnly}, pqPriv, true, "", ""},
		{"require, classical only: refused", config.PostQuantumRequire, []string{pqOnly, classicalOnly}, nil, false, "", "classical@example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var warnings []string
			client := &GPGClient{PostQuantum: tt.level, Warn: func(msg string) { warnings = append(warnings, msg) }}
			armored, err := client.EncryptToRecipients([]byte("hello"), tt.recipients, nil)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), "post-quantum") {
					t.Fatalf("expected a post-quantum error naming %q, got %v", tt.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("EncryptToRecipients: %v", err)
			}
			gotPQ, err := IsPostQuantumCiphertext([]byte(armored))
			if err != nil {
				t.Fatalf("IsPostQuantumCiphertext: %v", err)
			}
			if gotPQ != tt.wantPQ {
				t.Errorf("post-quantum ciphertext = %v, want %v", gotPQ, tt.wantPQ)
			}
			if tt.wantWarning == "" && len(warnings) != 0 {
				t.Errorf("unexpected warnings: %v", warnings)
			}
			if tt.wantWarning != "" && (len(warnings) != 1 || !strings.Contains(warnings[0], tt.wantWarning)) {
				t.Errorf("expected one warning naming %q, got %v", tt.wantWarning, warnings)
			}
			plaintext, err := DecryptWithKey(tt.decryptWith, []byte(armored))
			if err != nil || string(plaintext) != "hello" {
				t.Errorf("round trip failed: %q, %v", plaintext, err)
			}
		})
	}
}

func TestEncryptToRecipients_SigningOnlyKeyStillRefused(t *testing.T) {
	_, signingOnly := testKey(t, "sign@example.com", false, false)
	_, err := (&GPGClient{}).EncryptToRecipients([]byte("x"), []string{signingOnly}, nil)
	if err == nil || !strings.Contains(err.Error(), "signing-only key") {
		t.Fatalf("expected the signing-only error, got %v", err)
	}
}

func TestIsPostQuantumCiphertext_RejectsGarbage(t *testing.T) {
	if _, err := IsPostQuantumCiphertext([]byte("not a message")); err == nil {
		t.Error("expected an error for input that is not an OpenPGP message")
	}
}

func TestWarnIfClassical(t *testing.T) {
	_, both := testKey(t, "both@example.com", true, true)
	classicalMsg, err := (&GPGClient{PostQuantum: config.PostQuantumOff}).EncryptToRecipients([]byte("x"), []string{both}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pqMsg, err := (&GPGClient{PostQuantum: config.PostQuantumRequire}).EncryptToRecipients([]byte("x"), []string{both}, nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		level    config.PostQuantumLevel
		messages []string
		want     int
	}{
		{"off stays silent", config.PostQuantumOff, []string{classicalMsg}, 0},
		{"unset stays silent", "", []string{classicalMsg}, 0},
		{"warn on a classical value", config.PostQuantumWarn, []string{classicalMsg}, 1},
		{"require warns too, and does not fail", config.PostQuantumRequire, []string{classicalMsg}, 1},
		{"once per run", config.PostQuantumWarn, []string{classicalMsg, classicalMsg, classicalMsg}, 1},
		{"post-quantum value stays silent", config.PostQuantumRequire, []string{pqMsg}, 0},
		{"unreadable input stays silent", config.PostQuantumWarn, []string{"garbage"}, 0},
	}
	for _, tt := range tests {
		var warnings []string
		client := &GPGClient{PostQuantum: tt.level, Warn: func(msg string) { warnings = append(warnings, msg) }}
		for _, m := range tt.messages {
			client.warnIfClassical([]byte(m))
		}
		if len(warnings) != tt.want {
			t.Errorf("%s: %d warnings, want %d: %v", tt.name, len(warnings), tt.want, warnings)
		}
	}
}

func TestEncryptionSubkeyAlgorithms(t *testing.T) {
	classical, _ := testKey(t, "classical@example.com", true, false)
	both, _ := testKey(t, "both@example.com", true, true)
	signingOnly, _ := testKey(t, "signing@example.com", false, false)
	p384, err := generatePostQuantumKey(AlgoP384MLKEM768, "Test", "p384@example.com")
	if err != nil {
		t.Fatalf("generatePostQuantumKey: %v", err)
	}
	withRSA, _ := testKey(t, "rsa@example.com", false, false)
	entity := withRSA.GetEntity()
	if err := entity.AddEncryptionSubkey(&packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048}); err != nil {
		t.Fatalf("AddEncryptionSubkey: %v", err)
	}

	tests := []struct {
		name string
		key  *crypto.Key
		want []SubkeyAlgorithm
	}{
		{"classical", classical, []SubkeyAlgorithm{{"X25519", 256}}},
		{"both", both, []SubkeyAlgorithm{{"X25519", 256}, {"ML-KEM-768+X25519", 768}}},
		{"signing only", signingOnly, nil},
		{"P-384 post-quantum identity", p384, []SubkeyAlgorithm{{"ML-KEM-768+X25519", 768}}},
		{"RSA subkey", withRSA, []SubkeyAlgorithm{{"RSA", 2048}}},
	}
	for _, tt := range tests {
		got := encryptionSubkeyAlgorithms(tt.key)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: encryptionSubkeyAlgorithms = %v, want %v", tt.name, got, tt.want)
		}
	}

	_, stored := testKey(t, "stored@example.com", true, true)
	got, err := EncryptionSubkeyAlgorithmsOf(stored)
	if err != nil || len(got) != 2 || got[1].Algorithm != PostQuantumSubkeyAlgorithm {
		t.Errorf("EncryptionSubkeyAlgorithmsOf = %v, %v; want X25519 and %s", got, err, PostQuantumSubkeyAlgorithm)
	}
	if _, err := EncryptionSubkeyAlgorithmsOf("not base64!"); err == nil {
		t.Error("EncryptionSubkeyAlgorithmsOf should reject a value that is not base64")
	}
}

package gpg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func TestParseAlgorithm_PostQuantum(t *testing.T) {
	for name, want := range map[string]KeyAlgorithm{
		"ED25519-MLKEM768": AlgoED25519MLKEM768,
		"ed25519-mlkem768": AlgoED25519MLKEM768,
		"P384-MLKEM768":    AlgoP384MLKEM768,
	} {
		got, err := ParseAlgorithm(name)
		if err != nil || got != want {
			t.Errorf("ParseAlgorithm(%q) = %q, %v; want %q", name, got, err, want)
		}
		if !SupportedAlgorithms[got].PostQuantum {
			t.Errorf("%q should be marked post-quantum", name)
		}
	}
	// The primary key is what approved_algorithms is checked against.
	if algo, bits := GetAlgorithmForValidation(AlgoED25519MLKEM768); algo != "EdDSA Ed25519" || bits != 255 {
		t.Errorf("ED25519-MLKEM768 validates as %q/%d, want EdDSA Ed25519/255", algo, bits)
	}
	if algo, bits := GetAlgorithmForValidation(AlgoP384MLKEM768); algo != "ECC P-384" || bits != 384 {
		t.Errorf("P384-MLKEM768 validates as %q/%d, want ECC P-384/384", algo, bits)
	}
}

func TestGenerateKeyTemplate_RefusesPostQuantum(t *testing.T) {
	if _, err := GenerateKeyTemplate(AlgoED25519MLKEM768, "Test", "test@example.com", nil); err == nil {
		t.Fatal("a post-quantum algorithm has no gpg template; want an error")
	}
}

func TestGeneratePostQuantumKey(t *testing.T) {
	tests := []struct {
		algo    KeyAlgorithm
		primary packet.PublicKeyAlgorithm
	}{
		{AlgoED25519MLKEM768, packet.PubKeyAlgoEdDSA},
		{AlgoP384MLKEM768, packet.PubKeyAlgoECDSA},
	}
	for _, tt := range tests {
		t.Run(string(tt.algo), func(t *testing.T) {
			key, err := generatePostQuantumKey(tt.algo, "Test User", "test@example.com")
			if err != nil {
				t.Fatalf("generatePostQuantumKey: %v", err)
			}
			entity := key.GetEntity()
			if entity.PrimaryKey.Version != 4 || entity.PrimaryKey.PubKeyAlgo != tt.primary {
				t.Errorf("primary key is v%d algorithm %d, want v4 algorithm %d",
					entity.PrimaryKey.Version, entity.PrimaryKey.PubKeyAlgo, tt.primary)
			}
			if len(entity.Subkeys) != 1 {
				t.Fatalf("key has %d subkeys, want exactly one", len(entity.Subkeys))
			}
			subkey := entity.Subkeys[0].PublicKey
			if subkey.Version != 4 || subkey.PubKeyAlgo != packet.PubKeyAlgoMlkem768X25519 {
				t.Errorf("subkey is v%d algorithm %d, want v4 algorithm 35", subkey.Version, subkey.PubKeyAlgo)
			}
			if postQuantum, classical := encryptionKinds(key); !postQuantum || classical {
				t.Errorf("encryptionKinds = (pq %v, classical %v), want post-quantum only", postQuantum, classical)
			}
			if !key.IsPrivate() {
				t.Error("generated key should hold the private key")
			}
			if _, ok := entity.Identities["Test User <test@example.com>"]; !ok {
				t.Errorf("identity missing, have %v", entity.Identities)
			}
			twoYears := time.Now().Add(postQuantumKeyLifetime)
			if key.IsExpired(twoYears.Add(-time.Hour).Unix()) || !key.IsExpired(twoYears.Add(time.Hour).Unix()) {
				t.Error("key should expire two years after creation")
			}
		})
	}
	if _, err := generatePostQuantumKey(AlgoP384, "Test", "test@example.com"); err == nil {
		t.Error("a classical algorithm should be refused")
	}
}

func TestCreatePostQuantumKey_RefusesOldGPG(t *testing.T) {
	previous := GetGPGProgram()
	t.Cleanup(func() { setGPGProgramInternal(previous) })
	fake := filepath.Join(t.TempDir(), "gpg")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho 'gpg (GnuPG) 2.4.4'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	setGPGProgramInternal(fake)

	_, err := (&GPGClient{}).CreatePostQuantumKey(AlgoED25519MLKEM768, "Test", "test@example.com", true)
	if err == nil || !strings.Contains(err.Error(), "2.5.25") {
		t.Fatalf("want an error naming GnuPG 2.5.25, got %v", err)
	}
}

func TestSecretKeygrips(t *testing.T) {
	listing := `sec:-:255:22:46746E62AE77558D:1797280528:::-:::scESC:::+::ed25519:::0:
grp:::::::::2E806330FA5F6FC741EFB36DE5E4211ED1E270E0:
ssb:-:0:35:7BC7E13978744E0F:1797280528::::::e:::+::mlk768::
grp:::::::::97E1105891547FB2BD390C8E504D3A5DEAC11617,96DC83E373E4F925C75EDAFF02F3DE0584C41C92:
`
	if got := secretKeygrips(listing, false); len(got) != 3 {
		t.Errorf("all keygrips = %v, want 3", got)
	}
	if got := secretKeygrips(listing, true); len(got) != 2 {
		t.Errorf("encryption keygrips = %v, want 2", got)
	}
}

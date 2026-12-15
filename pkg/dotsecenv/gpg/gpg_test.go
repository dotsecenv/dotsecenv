package gpg

import (
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"testing"
)

func TestInferCurveFromBitLength(t *testing.T) {
	tests := []struct {
		bits   int
		algoID int
		want   string
	}{
		{256, 18, "P-256"},   // ECDH
		{256, 19, "P-256"},   // ECDSA
		{255, 22, "Ed25519"}, // EdDSA
		{384, 19, "P-384"},
		{521, 19, "P-521"},
		{456, 22, "Ed448"}, // EdDSA
		{2048, 1, ""},      // RSA
	}

	for _, tt := range tests {
		got := inferCurveFromBitLength(tt.bits, tt.algoID)
		if got != tt.want {
			t.Errorf("inferCurveFromBitLength(%d, %d) = %q, want %q", tt.bits, tt.algoID, got, tt.want)
		}
	}
}

func TestIsValidCurveName(t *testing.T) {
	tests := []struct {
		curve string
		want  bool
	}{
		{"P-256", true},
		{"Ed25519", true},
		{"invalid char@", false},
		{"", false},
		{"secp256k1", true},
	}

	for _, tt := range tests {
		got := isValidCurveName(tt.curve)
		if got != tt.want {
			t.Errorf("isValidCurveName(%q) = %v, want %v", tt.curve, got, tt.want)
		}
	}
}

func TestGPGClient_ExtractAlgorithmAndCurve(t *testing.T) {
	client := DefaultGPGClient

	tests := []struct {
		full  string
		algo  string
		curve string
	}{
		{"ECC P-384", "ECC", "P-384"},
		{"EdDSA Ed25519", "EdDSA", "Ed25519"},
		{"RSA", "RSA", ""},
		{"", "", ""},
		{"One", "One", ""},
	}

	for _, tt := range tests {
		algo, curve := client.ExtractAlgorithmAndCurve(tt.full)
		if algo != tt.algo || curve != tt.curve {
			t.Errorf("ExtractAlgorithmAndCurve(%q) = (%q, %q), want (%q, %q)", tt.full, algo, curve, tt.algo, tt.curve)
		}
	}
}

// The IDs must match the OpenPGP registry (RFC 9580 and RFC 9980). go-crypto's
// constants are the reference, so a wrong ID here fails the build of this test.
func TestGPGAlgoIDsMatchOpenPGPRegistry(t *testing.T) {
	tests := []struct {
		id   int
		want packet.PublicKeyAlgorithm
		name string
	}{
		{GPGAlgoX25519, packet.PubKeyAlgoX25519, "X25519"},
		{GPGAlgoX448, packet.PubKeyAlgoX448, "X448"},
		{GPGAlgoEd25519, packet.PubKeyAlgoEd25519, "EdDSA Ed25519"},
		{GPGAlgoEd448, packet.PubKeyAlgoEd448, "EdDSA Ed448"},
		{GPGAlgoMLKEM768X25519, packet.PubKeyAlgoMlkem768X25519, "ML-KEM-768+X25519"},
		{GPGAlgoMLKEM1024X448, packet.PubKeyAlgoMlkem1024X448, "ML-KEM-1024+X448"},
	}
	for _, tt := range tests {
		if tt.id != int(tt.want) {
			t.Errorf("%s: ID %d, OpenPGP registry says %d", tt.name, tt.id, tt.want)
		}
		if got := getGPGAlgoName(tt.id); got != tt.name {
			t.Errorf("getGPGAlgoName(%d) = %q, want %q", tt.id, got, tt.name)
		}
	}
	if got := getGPGAlgoName(24); got != "Unknown" {
		t.Errorf("ID 24 is unassigned, got %q", got)
	}
}

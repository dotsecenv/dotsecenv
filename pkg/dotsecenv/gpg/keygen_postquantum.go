package gpg

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
	pgpcrypto "github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/identity"
)

// Post-quantum identity creation is experimental.
//
// GnuPG 2.5.25 cannot generate a key that RFC 9980 allows and that other
// OpenPGP libraries read: under a v4 primary key it aborts, and under a v5
// primary key it writes a subkey version the RFC forbids. dotsecenv therefore
// generates the key in this process and hands it to gpg, which keeps it from
// then on. The private key exists in this process's memory until the import
// returns, and gpg stores it without a passphrase until the passphrase step
// that follows.

// postQuantumKeyLifetime matches the "Expire-Date: 2y" of the gpg templates.
const postQuantumKeyLifetime = 2 * 365 * 24 * time.Hour

// generatePostQuantumKey returns a new private key with a classical v4
// signing primary key and one ML-KEM-768+X25519 encryption subkey. The key
// has no classical encryption subkey, so nothing can encrypt to it without
// post-quantum protection.
func generatePostQuantumKey(algo KeyAlgorithm, name, email string) (*pgpcrypto.Key, error) {
	now := time.Now()
	config := &packet.Config{
		DefaultHash:            crypto.SHA512,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionNone,
		KeyLifetimeSecs:        uint32(postQuantumKeyLifetime / time.Second),
		// One clock reading, so the primary key and the subkey share a creation time.
		Time: func() time.Time { return now },
	}
	switch algo {
	case AlgoED25519MLKEM768:
		config.Algorithm = packet.PubKeyAlgoEdDSA
	case AlgoP384MLKEM768:
		config.Algorithm = packet.PubKeyAlgoECDSA
		config.Curve = packet.CurveNistP384
	default:
		return nil, fmt.Errorf("%s is not a post-quantum algorithm", algo)
	}

	entity, err := openpgp.NewEntity(name, "", email, config)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the primary key: %w", err)
	}
	// NewEntity always adds a classical encryption subkey. Drop it before it
	// is ever serialized.
	entity.Subkeys = nil

	subkeyConfig := *config
	subkeyConfig.Algorithm = packet.PubKeyAlgoMlkem768X25519
	if err := entity.AddEncryptionSubkey(&subkeyConfig); err != nil {
		return nil, fmt.Errorf("failed to generate the ML-KEM-768+X25519 subkey: %w", err)
	}
	return pgpcrypto.NewKeyFromEntity(entity)
}

// CreatePostQuantumKey generates a post-quantum key, imports it into gpg,
// sets its passphrase through gpg's own prompt (unless noPassphrase), and
// checks that gpg can decrypt and sign with it. It returns the fingerprint.
//
// If any step after the import fails, the key is deleted from gpg again, so
// a key that is unprotected or does not work is never left behind.
func (c *GPGClient) CreatePostQuantumKey(algo KeyAlgorithm, name, email string, noPassphrase bool) (string, error) {
	if !SupportsPostQuantum() {
		return "", fmt.Errorf("post-quantum keys need GnuPG %d.%d.%d or later",
			MinPostQuantumVersion[0], MinPostQuantumVersion[1], MinPostQuantumVersion[2])
	}

	key, err := generatePostQuantumKey(algo, name, email)
	if err != nil {
		return "", err
	}
	fingerprint := strings.ToUpper(key.GetFingerprint())
	public, err := key.GetPublicKey()
	if err != nil {
		return "", fmt.Errorf("failed to serialize the public key: %w", err)
	}
	secret, err := key.Serialize()
	if err != nil {
		return "", fmt.Errorf("failed to serialize the secret key: %w", err)
	}

	// gpg reads the secret key from a pipe. dotsecenv never writes it to disk.
	importCmd := Command("--batch", "--import")
	importCmd.Stdin = bytes.NewReader(secret)
	importOutput, importErr := importCmd.CombinedOutput()
	clear(secret)
	key.ClearPrivateParams()

	if importErr == nil {
		err = c.protectAndTestKey(fingerprint, public, noPassphrase)
	} else {
		err = fmt.Errorf("failed to import the generated key into gpg: %w\nGPG error: %s", importErr, strings.TrimSpace(string(importOutput)))
	}
	if err == nil {
		return fingerprint, nil
	}
	if deleteErr := deleteKey(fingerprint); deleteErr != nil {
		return "", fmt.Errorf("%w\nthe key could not be removed from gpg (%v); remove it with: gpg --delete-secret-and-public-key %s", err, deleteErr, fingerprint)
	}
	return "", fmt.Errorf("%w\nthe key was removed from gpg again", err)
}

// protectAndTestKey sets the passphrase of an imported key, confirms that
// every part of it is protected, and runs an encrypt/decrypt and a
// sign/verify round trip between this process and gpg.
func (c *GPGClient) protectAndTestKey(fingerprint string, public []byte, noPassphrase bool) error {
	if !noPassphrase {
		// gpg stores an imported secret key without a passphrase, so the
		// passphrase is set in a second step, through gpg's own prompt.
		if _, err := c.runWithAgent([]string{"--change-passphrase", fingerprint}, nil); err != nil {
			return fmt.Errorf("failed to set a passphrase: %w", err)
		}
		if err := requireProtectedKey(fingerprint); err != nil {
			return err
		}
	}

	const probe = "dotsecenv post-quantum self-test"
	publicBase64 := base64.StdEncoding.EncodeToString(public)

	ciphertext, err := c.EncryptToRecipients([]byte(probe), []string{publicBase64}, nil)
	if err != nil {
		return fmt.Errorf("self-test failed to encrypt to the new key: %w", err)
	}
	plaintext, err := c.DecryptWithAgent([]byte(ciphertext), fingerprint)
	if err != nil {
		return fmt.Errorf("self-test: gpg failed to decrypt with the new key: %w", err)
	}
	if string(plaintext) != probe {
		return errors.New("self-test: gpg decrypted to different data than was encrypted")
	}

	signature, err := c.SignDataWithAgent(fingerprint, []byte(probe))
	if err != nil {
		return fmt.Errorf("self-test: gpg failed to sign with the new key: %w", err)
	}
	valid, err := identity.VerifySignatureWithPublicKey(publicBase64, []byte(probe), signature)
	if err != nil || !valid {
		return fmt.Errorf("self-test: the signature gpg made with the new key did not verify: %v", err)
	}
	return nil
}

// requireProtectedKey returns an error unless gpg-agent reports a passphrase
// on the primary key and on both halves of the ML-KEM-768+X25519 subkey.
func requireProtectedKey(fingerprint string) error {
	listing, err := Command("--with-colons", "--with-keygrip", "--list-secret-keys", fingerprint).Output()
	if err != nil {
		return fmt.Errorf("failed to list secret keys for %s: %w", fingerprint, err)
	}
	grips := secretKeygrips(string(listing), false)
	if len(grips) < 3 {
		return fmt.Errorf("gpg lists %d secret key parts for the new key, expected 3", len(grips))
	}
	for _, grip := range grips {
		protection, err := keygripProtection(grip)
		if err != nil {
			return err
		}
		if protection != "P" {
			return fmt.Errorf("gpg stored part of the key (keygrip %s) without a passphrase; "+
				"enter a non-empty passphrase when gpg asks, or pass --no-passphrase for a key that is meant to have none", grip)
		}
	}
	return nil
}

// deleteKey removes a key that dotsecenv just imported, secret part first.
func deleteKey(fingerprint string) error {
	for _, action := range []string{"--delete-secret-keys", "--delete-keys"} {
		if output, err := Command("--batch", "--yes", action, fingerprint).CombinedOutput(); err != nil {
			return fmt.Errorf("gpg %s: %w: %s", action, err, strings.TrimSpace(string(output)))
		}
	}
	return nil
}

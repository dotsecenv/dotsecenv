package gpg

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
)

// restrictEncryptionSubkeys returns a copy of key that keeps only one kind of
// encryption subkey: post-quantum (ML-KEM) or classical. Other subkeys stay.
// go-crypto picks the newest encryption subkey on its own, so restricting the
// candidates is how dotsecenv decides which kind a message is encrypted to.
func restrictEncryptionSubkeys(key *crypto.Key, postQuantum bool) (*crypto.Key, error) {
	entity := *key.GetEntity()
	entity.Subkeys = nil
	for _, subkey := range key.GetEntity().Subkeys {
		if subkey.PublicKey.PubKeyAlgo.CanEncrypt() && subkey.IsPQ() != postQuantum {
			continue
		}
		entity.Subkeys = append(entity.Subkeys, subkey)
	}
	return crypto.NewKeyFromEntity(&entity)
}

// PostQuantumSubkeyAlgorithm is the encryption subkey algorithm of the
// post-quantum identities dotsecenv creates, as approved_algorithms names it.
const PostQuantumSubkeyAlgorithm = "ML-KEM-768+X25519"

// SubkeyAlgorithm is the algorithm and size of one encryption subkey, named
// the way approved_algorithms checks it (e.g. "X25519", "ECC P-384",
// "ML-KEM-768+X25519").
type SubkeyAlgorithm struct {
	Algorithm string
	Bits      int
}

// encryptionSubkeyAlgorithms lists the subkeys that can be encrypted to now:
// valid, not revoked or expired, and flagged for encryption, as go-crypto
// requires before it picks one.
func encryptionSubkeyAlgorithms(key *crypto.Key) []SubkeyAlgorithm {
	var out []SubkeyAlgorithm
	for _, subkey := range key.GetEntity().Subkeys {
		pub := subkey.PublicKey
		if pub == nil || !pub.PubKeyAlgo.CanEncrypt() {
			continue
		}
		sig, err := subkey.Verify(time.Now(), nil)
		if err != nil || !sig.FlagsValid || (!sig.FlagEncryptCommunications && !sig.FlagEncryptStorage) {
			continue
		}
		out = append(out, subkeyAlgorithm(pub))
	}
	return out
}

// subkeyCurves maps go-crypto's curve names to the names and sizes that
// parseGPGAlgorithm and approved_algorithms use.
var subkeyCurves = map[packet.Curve]struct {
	name string
	bits int
}{
	packet.Curve25519:     {"cv25519", 256},
	packet.Curve448:       {"x448", 448},
	packet.CurveNistP256:  {"P-256", 256},
	packet.CurveNistP384:  {"P-384", 384},
	packet.CurveNistP521:  {"P-521", 521},
	packet.CurveSecP256k1: {"secp256k1", 256},
}

func subkeyAlgorithm(pub *packet.PublicKey) SubkeyAlgorithm {
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoMlkem768X25519:
		return SubkeyAlgorithm{PostQuantumSubkeyAlgorithm, 768}
	case packet.PubKeyAlgoMlkem1024X448:
		return SubkeyAlgorithm{"ML-KEM-1024+X448", 1024}
	}
	algoID := int(pub.PubKeyAlgo)
	if c, err := pub.Curve(); err == nil {
		known, ok := subkeyCurves[c]
		if !ok {
			// An unknown curve keeps its own name, so no ECC entry approves it.
			return SubkeyAlgorithm{parseGPGAlgorithm(algoID, string(c)), 0}
		}
		return SubkeyAlgorithm{parseGPGAlgorithm(algoID, known.name), known.bits}
	}
	bits, _ := pub.BitLength()
	return SubkeyAlgorithm{parseGPGAlgorithm(algoID, ""), int(bits)}
}

// encryptionKinds reports whether key can be encrypted to with a post-quantum
// subkey, and whether it can be encrypted to classically.
func encryptionKinds(key *crypto.Key) (postQuantum, classical bool) {
	if restricted, err := restrictEncryptionSubkeys(key, true); err == nil {
		// Without a usable ML-KEM subkey go-crypto falls back to a primary
		// key that can encrypt, so check what it would actually use.
		chosen, ok := restricted.GetEntity().EncryptionKey(time.Now(), nil)
		postQuantum = ok && chosen.PublicKey.IsPQ()
	}
	if restricted, err := restrictEncryptionSubkeys(key, false); err == nil {
		classical = IsKeyEncryptionCapable(restricted)
	}
	return postQuantum, classical
}

// selectRecipientKey applies the post-quantum level to one recipient. It
// returns the key to encrypt to, restricted to the subkey kind the level
// calls for, and a warning when the level is warn and the key has no
// post-quantum subkey. A key with only one kind is encrypted to with that
// kind at every level except require, which refuses a classical-only key.
func selectRecipientKey(key *crypto.Key, level config.PostQuantumLevel) (selected *crypto.Key, warning string, err error) {
	postQuantum, classical := encryptionKinds(key)
	uid, _ := GetKeyUID(key)
	if uid == "" {
		uid = "unknown"
	}
	if !postQuantum && !classical {
		return nil, "", fmt.Errorf("recipient %s has a signing-only key and cannot decrypt messages (requires an encryption-capable subkey)", uid)
	}

	usePostQuantum := postQuantum
	switch level {
	case config.PostQuantumRequire:
		if !postQuantum {
			return nil, "", fmt.Errorf("recipient %s has no post-quantum encryption subkey, and behavior.post_quantum_encryption is require", uid)
		}
	case config.PostQuantumWarn:
		if !postQuantum {
			warning = fmt.Sprintf("recipient %s has no post-quantum encryption subkey; encrypting to its classical subkey", uid)
		}
	default: // off or not set
		usePostQuantum = !classical
	}

	selected, err = restrictEncryptionSubkeys(key, usePostQuantum)
	if err != nil {
		return nil, "", fmt.Errorf("failed to select an encryption subkey for %s: %w", uid, err)
	}
	return selected, warning, nil
}

// IsPostQuantumCiphertext reports whether every recipient of an OpenPGP
// message, armored or binary, got its session key through a post-quantum
// algorithm. One classical recipient makes the whole message classical: the
// message is only as strong as its weakest session key packet. It reads the
// packet headers and does not decrypt anything.
func IsPostQuantumCiphertext(message []byte) (bool, error) {
	var body io.Reader = bytes.NewReader(message)
	if block, err := armor.Decode(bytes.NewReader(message)); err == nil {
		body = block.Body
	}

	recipients := 0
	packets := packet.NewReader(body)
	for {
		p, err := packets.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return false, fmt.Errorf("failed to read the message packets: %w", err)
		}
		encryptedKey, ok := p.(*packet.EncryptedKey)
		if !ok {
			break // the session key packets come first; the data follows
		}
		recipients++
		if encryptedKey.Algo != packet.PubKeyAlgoMlkem768X25519 && encryptedKey.Algo != packet.PubKeyAlgoMlkem1024X448 {
			return false, nil
		}
	}
	if recipients == 0 {
		return false, errors.New("not an OpenPGP message encrypted to a public key")
	}
	return true, nil
}

// warnIfClassical warns, once per run, when the level is warn or require and
// ciphertext was not encrypted to post-quantum subkeys only. Reading such a
// value is never refused: failing here would lock users out of their own data
// while they re-encrypt. Input it cannot parse is left to the decryption step.
func (c *GPGClient) warnIfClassical(ciphertext []byte) {
	if c.warnedClassicalRead || (c.PostQuantum != config.PostQuantumWarn && c.PostQuantum != config.PostQuantumRequire) {
		return
	}
	if postQuantum, err := IsPostQuantumCiphertext(ciphertext); err != nil || postQuantum {
		return
	}
	c.warnedClassicalRead = true
	c.warn("this value was encrypted without post-quantum protection; store it again to re-encrypt it (`dotsecenv validate` lists every such value)")
}

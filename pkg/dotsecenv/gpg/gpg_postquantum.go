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

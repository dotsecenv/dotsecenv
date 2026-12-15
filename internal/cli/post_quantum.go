package cli

import (
	"encoding/base64"
	"fmt"

	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/gpg"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/output"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/vault"
)

// checkPostQuantumGPG applies behavior.post_quantum_encryption to the gpg
// release: warn reports a gpg that is too old for post-quantum keys, require
// refuses to run with it.
func checkPostQuantumGPG(level config.PostQuantumLevel, supported bool, out *output.Handler) *Error {
	if supported || (level != config.PostQuantumWarn && level != config.PostQuantumRequire) {
		return nil
	}
	minimum := gpg.MinPostQuantumVersion
	message := fmt.Sprintf("post-quantum encryption needs GnuPG %d.%d.%d or later, and the configured gpg is older or did not report a version",
		minimum[0], minimum[1], minimum[2])
	if level == config.PostQuantumRequire {
		return NewError(message+" (behavior.post_quantum_encryption is require)", ExitGPGError)
	}
	out.Warnf(output.CodeWarnGeneric, "%s", message)
	return nil
}

// checkPostQuantumIdentity applies behavior.post_quantum_encryption to an
// identity's key: warn reports a key without a post-quantum encryption
// subkey, require refuses it.
func checkPostQuantumIdentity(level config.PostQuantumLevel, info *gpg.KeyInfo, out *output.Handler) *Error {
	if info == nil || info.HasPostQuantumSubkey || (level != config.PostQuantumWarn && level != config.PostQuantumRequire) {
		return nil
	}
	message := fmt.Sprintf("key %s has no post-quantum encryption subkey", info.Fingerprint)
	if level == config.PostQuantumRequire {
		return NewError(message+", and behavior.post_quantum_encryption is require", ExitAlgorithmNotAllowed)
	}
	out.Warnf(output.CodeWarnGeneric, "%s", message)
	return nil
}

// newGPGClient returns a gpg client that follows the post-quantum level and
// sends its warnings to out.
func newGPGClient(noPinentry bool, level config.PostQuantumLevel, out *output.Handler) *gpg.GPGClient {
	return &gpg.GPGClient{
		NoPinentry:  noPinentry,
		PostQuantum: level,
		Warn:        func(message string) { out.Warnf(output.CodeWarnGeneric, "%s", message) },
	}
}

// valueLacksPostQuantum reports whether a live stored value was encrypted
// without post-quantum protection. A value that cannot be read is not
// reported here; the signature checks cover it.
func valueLacksPostQuantum(value *vault.SecretValue) bool {
	if value.Deleted || value.Value == "" {
		return false
	}
	ciphertext, err := base64.StdEncoding.DecodeString(value.Value)
	if err != nil {
		return false
	}
	postQuantum, err := gpg.IsPostQuantumCiphertext(ciphertext)
	return err == nil && !postQuantum
}

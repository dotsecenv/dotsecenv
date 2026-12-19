package cli

import (
	"encoding/base64"
	"errors"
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

// postQuantumDocsURL explains post-quantum identities and their known risks.
const postQuantumDocsURL = "https://dotsecenv.com/concepts/post-quantum/"

// createPostQuantumIdentity creates an experimental post-quantum identity.
// dotsecenv generates the key and imports it into gpg, because gpg cannot
// generate a key that RFC 9980 allows.
func createPostQuantumIdentity(algo gpg.KeyAlgorithm, name, email string, opts IdentityCreateOptions, io *identityCreateIO, hasConfig bool) *Error {
	_, _ = fmt.Fprintf(io.stderr, "WARNING: post-quantum identities are experimental.\n"+
		"gpg cannot generate this key, so dotsecenv generates it and imports it into gpg.\n"+
		"See %s for what that means and the known risks.\n\n", postQuantumDocsURL)

	_, _ = fmt.Fprintf(io.stdout, "Generating %s key for %s <%s>...\n", opts.Algorithm, name, email)
	if opts.NoPassphrase {
		_, _ = fmt.Fprintf(io.stderr, "WARNING: Creating key without passphrase. Only use for CI/automation.\n\n")
	} else if !opts.NoPinentry {
		_, _ = fmt.Fprintf(io.stdout, "GPG will ask for the new passphrase three times, once for each part of the key.\n"+
			"Enter the same passphrase each time. GPG then asks for it once more to test the key.\n\n")
	}

	client := &gpg.GPGClient{NoPinentry: opts.NoPinentry}
	fingerprint, err := client.CreatePostQuantumKey(algo, name, email, opts.NoPassphrase)
	if err != nil {
		message := fmt.Sprintf("failed to create the post-quantum key: %v", err)
		if errors.Is(err, gpg.ErrPinentryRequired) {
			message += "\n\nSetting the passphrase needs pinentry. Run without --no-pinentry, or pass --no-passphrase for a key that is meant to have none."
		}
		return NewError(message, ExitGPGError)
	}

	printSuccessOutput(io.stdout, name, email, opts.Algorithm, fingerprint, hasConfig)
	return nil
}

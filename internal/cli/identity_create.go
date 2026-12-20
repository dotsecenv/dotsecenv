package cli

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/gpg"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/output"
)

// IdentityCreateOptions holds options for the identity create command.
type IdentityCreateOptions struct {
	Algorithm    string // Algorithm to use (P384, P521, ED25519, RSA4096, P384-MLKEM768, ED25519-MLKEM768)
	Name         string // User's full name
	Email        string // User's email address
	TemplateOnly bool   // If true, only output the template without generating
	NoPassphrase bool   // If true, create key without passphrase (for CI/automation)
	NoPinentry   bool   // Prevent GPG from launching pinentry
}

// identityCreateIO holds the I/O streams for identity creation.
type identityCreateIO struct {
	stdout io.Writer
	stderr io.Writer
	stdin  io.Reader
}

// IdentityCreate generates a new GPG key or outputs the generation template.
func (c *CLI) IdentityCreate(opts IdentityCreateOptions) *Error {
	io := &identityCreateIO{
		stdout: c.output.Stdout(),
		stderr: c.output.Stderr(),
		stdin:  c.stdin,
	}

	return identityCreateCore(opts, &c.config, io, true)
}

// IdentityCreateStandalone runs identity create without requiring full CLI initialization.
// This is used when no config exists yet. The system policy still applies.
func IdentityCreateStandalone(opts IdentityCreateOptions, out *output.Handler) *Error {
	cfg, _, polErr := loadAndApplyPolicy(config.DefaultConfig(), out.IsSilent(), out.Stderr())
	if polErr != nil {
		return polErr
	}

	// The default config uses a PATH lookup; a policy gpg.program replaces it.
	if err := gpg.ValidateAndSetGPGProgram(cfg.GPG.Program); err != nil {
		return NewError(fmt.Sprintf("GPG not found: %v", err), ExitGPGError)
	}

	io := &identityCreateIO{
		stdout: out.Stdout(),
		stderr: out.Stderr(),
		stdin:  out.Stdin(),
	}

	return identityCreateCore(opts, &cfg, io, false)
}

// identityCreateCore contains the shared logic for identity creation.
// hasConfig indicates whether a dotsecenv config file exists, which affects next-step guidance.
func identityCreateCore(opts IdentityCreateOptions, cfg *config.Config, io *identityCreateIO, hasConfig bool) *Error {
	// Parse and validate algorithm
	algo, parseErr := gpg.ParseAlgorithm(opts.Algorithm)
	if parseErr != nil {
		return NewError(parseErr.Error(), ExitGeneralError)
	}

	// Validate algorithm against config's approved_algorithms
	algoStr, bits := gpg.GetAlgorithmForValidation(algo)
	if !cfg.IsAlgorithmAllowed(algoStr, bits) {
		if isRSAAlgorithm(algoStr) {
			return NewError(fmt.Sprintf("algorithm '%s' is not allowed by your configuration\n\n%s%s",
				opts.Algorithm, cfg.GetAllowedAlgorithmsString(), rsaNotAllowedSuffix(algoStr)), ExitAlgorithmNotAllowed)
		}
		return NewError(fmt.Sprintf("algorithm '%s' is not allowed by your configuration\n\n%s\n\nTo use %s, add it to your config's approved_algorithms.\nSee https://dotsecenv.com/concepts/compliance/ for more details.",
			opts.Algorithm, cfg.GetAllowedAlgorithmsString(), opts.Algorithm), ExitAlgorithmNotAllowed)
	}

	// A post-quantum identity encrypts with an ML-KEM subkey, which
	// approved_algorithms must allow too.
	if gpg.SupportedAlgorithms[algo].PostQuantum && !cfg.IsAlgorithmAllowed(gpg.PostQuantumSubkeyAlgorithm, 768) {
		return NewError(fmt.Sprintf("algorithm '%s' is not allowed by your configuration: its encryption subkey is %s\n\n%s\n\nTo use %s, add this entry to your config's approved_algorithms:\n  - algo: ML-KEM\n    curves:\n      - %s\n    min_bits: 768\nSee https://dotsecenv.com/concepts/post-quantum/ for more details.",
			opts.Algorithm, gpg.PostQuantumSubkeyAlgorithm, cfg.GetAllowedAlgorithmsString(), opts.Algorithm, gpg.PostQuantumSubkeyAlgorithm), ExitAlgorithmNotAllowed)
	}

	// RSA is allowed here only because the config opted in; say why it is
	// still discouraged before generating a key the user will keep for years.
	if isRSAAlgorithm(algoStr) {
		_, _ = fmt.Fprintf(io.stderr, "WARNING: %s\nSee %s\n\n", rsaLegacyReason, rsaLegacyDocsURL)
	}

	// gpg cannot generate a post-quantum key, so there is nothing to template.
	postQuantum := gpg.SupportedAlgorithms[algo].PostQuantum
	if postQuantum && opts.TemplateOnly {
		return NewError(fmt.Sprintf("--template is not available for %s: gpg cannot generate this key, so dotsecenv generates it and there is no template", opts.Algorithm), ExitGeneralError)
	}
	if postQuantum && !gpg.SupportsPostQuantum() {
		minimum := gpg.MinPostQuantumVersion
		return NewError(fmt.Sprintf("%s needs GnuPG %d.%d.%d or later, and the configured gpg is older or did not report a version",
			opts.Algorithm, minimum[0], minimum[1], minimum[2]), ExitGPGError)
	}

	// Validate --no-passphrase requires --name and --email
	if opts.NoPassphrase && (opts.Name == "" || opts.Email == "") {
		return NewError("--no-passphrase requires --name and --email flags", ExitGeneralError)
	}

	// Print algorithm before prompting for interactive input
	if opts.Name == "" || opts.Email == "" {
		_, _ = fmt.Fprintf(io.stdout, "Generating %s key...\n", opts.Algorithm)
	}

	// Prompt for name if not provided
	name := opts.Name
	if name == "" {
		var err error
		name, err = promptForInputWith(io.stderr, io.stdin, "Enter your full name: ")
		if err != nil {
			return NewError(fmt.Sprintf("failed to read name: %v", err), ExitGeneralError)
		}
		if name == "" {
			return NewError("name cannot be empty", ExitGeneralError)
		}
	}

	// Prompt for email if not provided
	email := opts.Email
	if email == "" {
		var err error
		email, err = promptForInputWith(io.stderr, io.stdin, "Enter your email address: ")
		if err != nil {
			return NewError(fmt.Sprintf("failed to read email: %v", err), ExitGeneralError)
		}
		if email == "" {
			return NewError("email cannot be empty", ExitGeneralError)
		}
	}

	if postQuantum {
		return createPostQuantumIdentity(algo, name, email, opts, io, hasConfig)
	}

	// Build template options
	templateOpts := &gpg.KeyTemplateOptions{
		NoPassphrase: opts.NoPassphrase,
	}

	// Generate the template
	template, templateErr := gpg.GenerateKeyTemplate(algo, name, email, templateOpts)
	if templateErr != nil {
		return NewError(fmt.Sprintf("failed to generate template: %v", templateErr), ExitGeneralError)
	}

	// If template-only mode, print shell-friendly wrapper
	if opts.TemplateOnly {
		printTemplateOutput(io.stdout, opts.Algorithm, template)
		return nil
	}

	// Generate the key using GPG
	_, _ = fmt.Fprintf(io.stdout, "Generating %s key for %s <%s>...\n", opts.Algorithm, name, email)
	if opts.NoPassphrase {
		_, _ = fmt.Fprintf(io.stderr, "WARNING: Creating key without passphrase. Only use for CI/automation.\n\n")
	} else if !opts.NoPinentry {
		_, _ = fmt.Fprintf(io.stdout, "GPG will prompt for a passphrase to protect your key.\n\n")
	}

	fingerprint, genErr := generateGPGKeyWithTemplate(template, opts.NoPinentry)
	if genErr != nil {
		return genErr
	}

	// Print success output
	printSuccessOutput(io.stdout, name, email, opts.Algorithm, fingerprint, hasConfig)

	return nil
}

// promptForInputWith prompts the user for input and returns the trimmed response.
func promptForInputWith(w io.Writer, r io.Reader, prompt string) (string, error) {
	_, _ = fmt.Fprint(w, prompt)
	reader := bufio.NewReader(r)
	input, err := reader.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(input), nil
}

// printTemplateOutput prints the shell-friendly template wrapper.
func printTemplateOutput(w io.Writer, algorithm, template string) {
	_, _ = fmt.Fprintf(w, "#!/bin/bash\n")
	_, _ = fmt.Fprintf(w, "# GPG Key Generation Template\n")
	_, _ = fmt.Fprintf(w, "# Algorithm: %s\n", algorithm)
	_, _ = fmt.Fprintf(w, "#\n")
	_, _ = fmt.Fprintf(w, "# Run: bash <this-file> OR pipe to bash\n\n")
	_, _ = fmt.Fprintf(w, "TEMPLATE_FILE=$(mktemp)\n")
	_, _ = fmt.Fprintf(w, "cat > \"$TEMPLATE_FILE\" << 'DOTSECENV_TEMPLATE'\n")
	_, _ = fmt.Fprintf(w, "%s", template)
	_, _ = fmt.Fprintf(w, "DOTSECENV_TEMPLATE\n\n")
	_, _ = fmt.Fprintf(w, "echo \"Template: $TEMPLATE_FILE\"\n")
	_, _ = fmt.Fprintf(w, "gpg --batch --generate-key \"$TEMPLATE_FILE\"\n")
}

// printSuccessOutput prints the success message and next steps.
// hasConfig indicates whether a dotsecenv config file already exists.
func printSuccessOutput(w io.Writer, name, email, algorithm, fingerprint string, hasConfig bool) {
	_, _ = fmt.Fprintf(w, "\nKey generation successful!\n\n")
	_, _ = fmt.Fprintf(w, "Created GPG key for %s <%s>\n", name, email)
	_, _ = fmt.Fprintf(w, "  Algorithm:   %s\n", algorithm)
	_, _ = fmt.Fprintf(w, "  Fingerprint: %s\n\n", fingerprint)

	// Export and display the public key
	pubKey, pubKeyErr := exportPublicKeyByFingerprint(fingerprint)
	if pubKeyErr == nil {
		_, _ = fmt.Fprintf(w, "To export your public key:\n")
		_, _ = fmt.Fprintf(w, "  gpg --armor --export %s\n", fingerprint)
		_, _ = fmt.Fprintf(w, "%s\n", pubKey)
	} else {
		_, _ = fmt.Fprintf(w, "To export your public key:\n")
		_, _ = fmt.Fprintf(w, "  gpg --armor --export %s\n\n", fingerprint)
	}

	if algo, err := gpg.ParseAlgorithm(algorithm); err == nil && gpg.SupportedAlgorithms[algo].PostQuantum {
		_, _ = fmt.Fprintf(w, "This secret key cannot be backed up or moved to another machine:\n")
		_, _ = fmt.Fprintf(w, "  gpg --export-secret-keys leaves the post-quantum subkey out without an error.\n\n")
		_, _ = fmt.Fprintf(w, "GitHub rejects a public key that carries the post-quantum subkey.\n")
		_, _ = fmt.Fprintf(w, "To add this key to GitHub for commit signing, export it without the subkey:\n")
		_, _ = fmt.Fprintf(w, "  gpg --armor --export-filter drop-subkey='usage =~ e' --export %s\n\n", fingerprint)
	} else {
		_, _ = fmt.Fprintf(w, "To export your secret key (keep this safe!):\n")
		_, _ = fmt.Fprintf(w, "  gpg --armor --export-secret-keys %s\n", fingerprint)
		_, _ = fmt.Fprintf(w, "  WARNING: Never share your secret key. Store it securely.\n\n")
	}

	if !hasConfig {
		_, _ = fmt.Fprintf(w, "Next steps:\n")
		_, _ = fmt.Fprintf(w, "  1. Create a dotsecenv config:\n")
		_, _ = fmt.Fprintf(w, "       dotsecenv init config\n")
		_, _ = fmt.Fprintf(w, "  2. Review the created config, then login:\n")
		_, _ = fmt.Fprintf(w, "       dotsecenv login %s\n", fingerprint)
	} else {
		_, _ = fmt.Fprintf(w, "Next step - login to dotsecenv:\n")
		_, _ = fmt.Fprintf(w, "  dotsecenv login %s\n", fingerprint)
	}
}

// generateGPGKeyWithTemplate generates a GPG key using the provided template.
// Returns the fingerprint that gpg reported for the key it created.
func generateGPGKeyWithTemplate(template string, noPinentry bool) (string, *Error) {
	client := &gpg.GPGClient{NoPinentry: noPinentry}
	fingerprint, err := client.GenerateKey(template)
	if err != nil {
		return "", NewError(fmt.Sprintf("failed to generate GPG key: %v", err), ExitGPGError)
	}
	return fingerprint, nil
}

// exportPublicKeyByFingerprint exports the public key in ASCII armor format.
func exportPublicKeyByFingerprint(fingerprint string) (string, error) {
	cmd := gpg.Command("--armor", "--export", fingerprint)
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to export public key: %w", err)
	}
	return string(output), nil
}

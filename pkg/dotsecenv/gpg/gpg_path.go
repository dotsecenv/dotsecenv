package gpg

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// MinPostQuantumVersion is the first GnuPG release dotsecenv accepts for
// post-quantum (RFC 9980) keys. Earlier releases cannot protect the ML-KEM
// half of a secret key with a passphrase.
var MinPostQuantumVersion = [3]int{2, 5, 25}

var (
	// resolvedGPGPath caches the resolved GPG path
	resolvedGPGPath string
	resolvedOnce    sync.Once
	configuredPath  string

	// gpgVersion caches the version the configured gpg reports.
	gpgVersion     [3]int
	gpgVersionOK   bool
	gpgVersionOnce sync.Once
)

// ValidateAndSetGPGProgram validates and sets the GPG program path.
// It returns an error if validation fails.
//
// Validation rules:
//   - "PATH": explicitly infer gpg from system PATH (silent, no warning)
//   - Absolute path: must point to an existing, executable program
//   - Empty/missing: returns an error (must be explicitly configured)
func ValidateAndSetGPGProgram(program string) error {
	// Empty/missing program is an error - must be explicitly configured
	if program == "" {
		return errors.New("gpg.program must be configured (set to 'PATH' or an absolute path)")
	}

	// "PATH" means explicitly infer from system PATH (silent, no warning)
	if program == "PATH" {
		gpgPath, err := exec.LookPath("gpg")
		if err != nil {
			return errors.New("gpg.program set to PATH but gpg not found in system PATH")
		}
		setGPGProgramInternal(gpgPath)
		return nil
	}

	// Must be an absolute path
	if !filepath.IsAbs(program) {
		return fmt.Errorf("gpg.program must be 'PATH' or an absolute path, got: %s", program)
	}

	// Validate that the file exists and is executable
	if !isExecutableFile(program) {
		return fmt.Errorf("gpg.program is not an executable file: %s", program)
	}

	// Path is valid, set it
	setGPGProgramInternal(program)
	return nil
}

// setGPGProgramInternal sets the configured GPG program path.
// This is an internal function - use ValidateAndSetGPGProgram for external callers.
func setGPGProgramInternal(path string) {
	configuredPath = path
	// Reset cache when config changes
	resolvedOnce = sync.Once{}
	resolvedGPGPath = ""
	gpgVersionOnce = sync.Once{}
}

// GetGPGProgram returns the path to the GPG executable.
// This returns the path set by ValidateAndSetGPGProgram().
// If validation was not performed, returns empty string.
func GetGPGProgram() string {
	resolvedOnce.Do(func() {
		resolvedGPGPath = configuredPath
	})
	return resolvedGPGPath
}

// Version returns the version of the configured gpg, read once per program
// path from `gpg --version`. ok is false when gpg cannot be run or its first
// output line has no x.y.z version.
func Version() (version [3]int, ok bool) {
	gpgVersionOnce.Do(func() {
		out, err := exec.Command(GetGPGProgram(), "--version").Output()
		if err != nil {
			gpgVersion, gpgVersionOK = [3]int{}, false
			return
		}
		gpgVersion, gpgVersionOK = parseGPGVersion(string(out))
	})
	return gpgVersion, gpgVersionOK
}

// SupportsPostQuantum reports whether the configured gpg is recent enough for
// post-quantum keys (MinPostQuantumVersion or later).
func SupportsPostQuantum() bool {
	version, ok := Version()
	return ok && versionAtLeast(version, MinPostQuantumVersion)
}

// Command returns a command that runs the configured gpg with args. On a gpg
// that supports post-quantum keys it adds --allow-9980, which gpg needs to
// list an ML-KEM subkey as valid and to decrypt with it. Older releases
// reject the option, so it is not passed to them.
func Command(args ...string) *exec.Cmd {
	if SupportsPostQuantum() {
		args = append([]string{"--allow-9980"}, args...)
	}
	return exec.Command(GetGPGProgram(), args...)
}

// parseGPGVersion reads the x.y.z version from the first line of
// `gpg --version`, for example "gpg (GnuPG) 2.5.25".
func parseGPGVersion(output string) (version [3]int, ok bool) {
	firstLine, _, _ := strings.Cut(output, "\n")
	fields := strings.Fields(firstLine)
	if len(fields) < 3 || fields[0] != "gpg" {
		return [3]int{}, false
	}
	parts := strings.SplitN(fields[len(fields)-1], ".", 3)
	if len(parts) != 3 {
		return [3]int{}, false
	}
	for i, part := range parts {
		// The patch level can carry a suffix such as "25-beta3".
		digits := part
		if cut := strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }); cut >= 0 {
			digits = part[:cut]
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			return [3]int{}, false
		}
		version[i] = n
	}
	return version, true
}

// versionAtLeast reports whether version is minimum or later.
func versionAtLeast(version, minimum [3]int) bool {
	for i := range version {
		if version[i] != minimum[i] {
			return version[i] > minimum[i]
		}
	}
	return true
}

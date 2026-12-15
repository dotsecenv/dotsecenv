package gpg

import (
	"fmt"
	"os/exec"
	"strings"
)

// HasUnprotectedEncryptionKey reports whether gpg-agent holds an
// encryption-capable secret key or subkey of fingerprint without a
// passphrase. Smartcard keys and keys whose protection gpg-agent does not
// report count as protected.
func (c *GPGClient) HasUnprotectedEncryptionKey(fingerprint string) (bool, error) {
	listing, err := Command("--with-colons", "--with-keygrip", "--list-secret-keys", fingerprint).Output()
	if err != nil {
		return false, fmt.Errorf("failed to list secret keys for %s: %w", fingerprint, err)
	}
	for _, grip := range encryptionKeygrips(string(listing)) {
		info, err := exec.Command("gpg-connect-agent", "--no-autostart", "KEYINFO "+grip, "/bye").Output()
		if err != nil {
			return false, fmt.Errorf("failed to query gpg-agent for keygrip %s: %w", grip, err)
		}
		if keyinfoProtection(string(info)) == "C" {
			return true, nil
		}
	}
	return false, nil
}

// AgentCacheTTLs returns gpg-agent's default-cache-ttl and max-cache-ttl in
// seconds, as gpgconf reports them.
func (c *GPGClient) AgentCacheTTLs() (defaultTTL, maxTTL string, err error) {
	out, err := exec.Command("gpgconf", "--list-options", "gpg-agent").Output()
	if err != nil {
		return "", "", fmt.Errorf("failed to read gpg-agent options: %w", err)
	}
	return gpgconfOption(string(out), "default-cache-ttl"), gpgconfOption(string(out), "max-cache-ttl"), nil
}

// encryptionKeygrips returns the keygrips of the secret keys in a
// `--with-colons --with-keygrip --list-secret-keys` listing whose own
// capabilities include encryption.
func encryptionKeygrips(listing string) []string {
	var grips []string
	encrypts := false
	for line := range strings.SplitSeq(listing, "\n") {
		fields := strings.Split(line, ":")
		switch fields[0] {
		case "sec", "ssb":
			// Field 12 holds the key's own capabilities in lower case.
			encrypts = len(fields) > 11 && strings.Contains(fields[11], "e")
		case "grp":
			if encrypts && len(fields) > 9 && fields[9] != "" {
				// A composite (ML-KEM) subkey lists one keygrip per half.
				grips = append(grips, strings.Split(fields[9], ",")...)
			}
			encrypts = false
		}
	}
	return grips
}

// keyinfoProtection returns the protection field of a gpg-agent KEYINFO
// status line: "P" for a passphrase, "C" for none, "-" when unknown.
func keyinfoProtection(response string) string {
	for line := range strings.SplitSeq(response, "\n") {
		fields := strings.Fields(line)
		// S KEYINFO <keygrip> <type> <serialno> <idstr> <cached> <protection> ...
		if len(fields) > 7 && fields[0] == "S" && fields[1] == "KEYINFO" {
			return fields[7]
		}
	}
	return ""
}

// gpgconfOption returns the effective value of option in a
// `gpgconf --list-options` listing: the configured value, else the default.
func gpgconfOption(listing, option string) string {
	for line := range strings.SplitSeq(listing, "\n") {
		fields := strings.Split(line, ":")
		if fields[0] != option || len(fields) < 10 {
			continue
		}
		if fields[9] != "" {
			return fields[9]
		}
		return fields[7]
	}
	return ""
}

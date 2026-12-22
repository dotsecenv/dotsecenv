package vault

import (
	"fmt"
	"os"
)

// DetectVaultVersion reads just the first line of a vault file and extracts the version
// from the header marker without parsing the full header JSON.
func DetectVaultVersion(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			// Non-existent vault is treated as "no version" - will create with latest
			return 0, nil
		}
		return 0, fmt.Errorf("failed to open vault: %w", err)
	}
	defer func() { _ = f.Close() }()

	// Check if file is empty
	info, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("failed to stat vault: %w", err)
	}
	if info.Size() == 0 {
		// Empty file is treated as "no version" - will create with latest
		return 0, nil
	}

	scanner := newLineScanner(f)

	// Line 1: Header marker
	if !scanner.Scan() {
		return 0, fmt.Errorf("empty vault file")
	}
	markerLine := scanner.Text()

	if err := refuseFormat1(markerLine, 0); err != nil {
		return 0, err
	}
	if err := ValidateHeaderMarker(markerLine); err != nil {
		return 0, err
	}

	// Line 2: JSON header (contains version)
	if !scanner.Scan() {
		return 0, fmt.Errorf("missing header JSON line")
	}
	headerLine := scanner.Text()

	version, err := detectVersionFromJSON([]byte(headerLine))
	if err != nil {
		return 0, err
	}
	return version, refuseFormat1("", version)
}

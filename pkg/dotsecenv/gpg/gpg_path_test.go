package gpg

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateAndSetGPGProgram_AbsolutePath(t *testing.T) {
	// Find a real GPG executable to test with
	gpgPath, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not found in PATH, skipping test")
	}

	err = ValidateAndSetGPGProgram(gpgPath)
	if err != nil {
		t.Errorf("ValidateAndSetGPGProgram(%q) returned error: %v", gpgPath, err)
	}

	// Verify the path was set
	if GetGPGProgram() != gpgPath {
		t.Errorf("GetGPGProgram() = %q, want %q", GetGPGProgram(), gpgPath)
	}
}

func TestValidateAndSetGPGProgram_PATH(t *testing.T) {
	// This test requires gpg to be in PATH
	gpgPath, err := exec.LookPath("gpg")
	if err != nil {
		t.Skip("gpg not found in PATH, skipping test")
	}

	err = ValidateAndSetGPGProgram("PATH")
	if err != nil {
		t.Errorf("ValidateAndSetGPGProgram(\"PATH\") returned error: %v", err)
	}

	// Verify the path was set to the resolved path from PATH
	if GetGPGProgram() != gpgPath {
		t.Errorf("GetGPGProgram() = %q, want %q", GetGPGProgram(), gpgPath)
	}
}

func TestValidateAndSetGPGProgram_RelativePath(t *testing.T) {
	err := ValidateAndSetGPGProgram("gpg")
	if err == nil {
		t.Error("ValidateAndSetGPGProgram(\"gpg\") should return error for relative path")
	}

	if !strings.Contains(err.Error(), "absolute path") {
		t.Errorf("error message should mention 'absolute path': %s", err.Error())
	}
}

func TestValidateAndSetGPGProgram_NonExistent(t *testing.T) {
	nonExistent := "/nonexistent/path/to/gpg"
	err := ValidateAndSetGPGProgram(nonExistent)
	if err == nil {
		t.Errorf("ValidateAndSetGPGProgram(%q) should return error for non-existent file", nonExistent)
	}

	if !strings.Contains(err.Error(), "not an executable") {
		t.Errorf("error message should mention 'not an executable': %s", err.Error())
	}
}

func TestValidateAndSetGPGProgram_EmptyPath_ReturnsError(t *testing.T) {
	err := ValidateAndSetGPGProgram("")
	if err == nil {
		t.Error("ValidateAndSetGPGProgram(\"\") should return error")
	}

	if !strings.Contains(err.Error(), "must be configured") {
		t.Errorf("error message should mention 'must be configured': %s", err.Error())
	}
}

func TestValidateAndSetGPGProgram_NotExecutable(t *testing.T) {
	// Create a temporary file that is not executable
	tmpDir := t.TempDir()
	tmpFile := filepath.Join(tmpDir, "fake-gpg")
	if err := os.WriteFile(tmpFile, []byte("#!/bin/sh\necho hello"), 0o644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	err := ValidateAndSetGPGProgram(tmpFile)
	if err == nil {
		t.Errorf("ValidateAndSetGPGProgram(%q) should return error for non-executable file", tmpFile)
	}

	if !strings.Contains(err.Error(), "not an executable") {
		t.Errorf("error message should mention 'not an executable': %s", err.Error())
	}
}

func TestParseGPGVersion(t *testing.T) {
	tests := []struct {
		out  string
		want [3]int
		ok   bool
	}{
		{"gpg (GnuPG) 2.5.25\nlibgcrypt 1.12.5\n", [3]int{2, 5, 25}, true},
		{"gpg (GnuPG) 2.4.4\nlibgcrypt 1.10.3\n", [3]int{2, 4, 4}, true},
		{"gpg (GnuPG/MacGPG2) 2.2.41\n", [3]int{2, 2, 41}, true},
		{"gpg (GnuPG) 2.5.25-beta3\n", [3]int{2, 5, 25}, true},
		{"gpg (GnuPG) 2.5\n", [3]int{}, false},
		{"not gpg\n", [3]int{}, false},
		{"", [3]int{}, false},
	}
	for _, tt := range tests {
		got, ok := parseGPGVersion(tt.out)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseGPGVersion(%q) = %v, %v; want %v, %v", tt.out, got, ok, tt.want, tt.ok)
		}
	}
}

func TestVersionAtLeast(t *testing.T) {
	minimum := [3]int{2, 5, 25}
	for v, want := range map[[3]int]bool{
		{2, 5, 25}: true, {2, 5, 26}: true, {2, 6, 0}: true, {3, 0, 0}: true,
		{2, 5, 24}: false, {2, 4, 99}: false, {1, 9, 99}: false,
	} {
		if got := versionAtLeast(v, minimum); got != want {
			t.Errorf("versionAtLeast(%v, %v) = %v, want %v", v, minimum, got, want)
		}
	}
}

// A fake gpg that reports a version and echoes its arguments shows whether
// Command adds --allow-9980.
func TestCommand_AllowsRFC9980OnlyOnNewGPG(t *testing.T) {
	previous := GetGPGProgram()
	t.Cleanup(func() { setGPGProgramInternal(previous) })
	for version, wantFlag := range map[string]bool{"2.5.25": true, "2.5.24": false, "2.4.4": false} {
		dir := t.TempDir()
		fake := filepath.Join(dir, "gpg")
		script := "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'gpg (GnuPG) " + version + "'; exit 0; fi\necho \"$@\"\n"
		if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := ValidateAndSetGPGProgram(fake); err != nil {
			t.Fatal(err)
		}
		out, err := Command("--list-keys").Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(out), "--allow-9980"); got != wantFlag {
			t.Errorf("gpg %s: args %q, --allow-9980 present = %v, want %v", version, strings.TrimSpace(string(out)), got, wantFlag)
		}
		if got := SupportsPostQuantum(); got != wantFlag {
			t.Errorf("gpg %s: SupportsPostQuantum() = %v, want %v", version, got, wantFlag)
		}
	}
}

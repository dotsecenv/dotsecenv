package main_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 'secret put' was renamed to 'secret store'. The old name must fail with a
// pointer to the upgrade file, before it reads stdin or touches a vault.
func TestSecretPut_RefusesWithPointerToStore(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "config.yaml")
	vaultPath := filepath.Join(tmpDir, "vault")
	writeTestConfig(t, configPath, []string{vaultPath})
	if _, stderr, err := runCmd("init", "vault", "-v", vaultPath); err != nil {
		t.Fatalf("init vault: %v\n%s", err, stderr)
	}
	before, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}

	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdinR.Close() }()
	if _, err := stdinW.WriteString("value"); err != nil {
		t.Fatal(err)
	}
	_ = stdinW.Close()

	cmd := exec.Command(binaryPath, "-c", configPath, "secret", "put", "MY_KEY", "-v", "1", "--share", "--json")
	cmd.Env = filteredEnv()
	cmd.Stdin = stdinR
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("secret put: want exit 1, got %v\nstderr: %s", err, stderr.String())
	}
	want := "'secret put' was renamed to 'secret store' in release 0.4.6 and is no longer accepted.\n" +
		"Upgrade its callers with .releasetools/mind-the-diff/0.15.0.md."
	if !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr = %q, want it to contain %q", stderr.String(), want)
	}
	if rest, _ := io.ReadAll(stdinR); string(rest) != "value" {
		t.Errorf("secret put read stdin; left %q", rest)
	}
	after, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("secret put changed the vault")
	}
}

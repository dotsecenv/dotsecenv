package main_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const upgradeFile = ".releasetools/mind-the-diff/0.15.0.md"

// format1Vaults returns the two shapes a format 1 vault has on disk: the
// header marker of release 0.3.3, and the marker later releases wrote.
func format1Vaults(t *testing.T) map[string][]byte {
	t.Helper()
	fixture, err := os.ReadFile(filepath.Join("..", "..", "pkg", "dotsecenv", "vault", "testdata", "vault_v1.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	old := bytes.Replace(fixture, []byte("# === VAULT HEADER ==="), []byte("# === VAULT HEADER v1 ==="), 1)
	if bytes.Equal(old, fixture) {
		t.Fatal("fixture has no header marker to replace")
	}
	return map[string][]byte{"current marker": fixture, "0.3.3 marker": old}
}

// A format 1 vault is refused, with the upgrade file named, and never rewritten.
func TestFormat1Vault_Refused(t *testing.T) {
	for name, content := range format1Vaults(t) {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			vaultPath := filepath.Join(dir, "vault")
			configPath := filepath.Join(dir, "config.yaml")
			writeTestConfig(t, configPath, []string{vaultPath})
			env := doctorEnv(t)

			for _, args := range [][]string{
				{"-c", configPath, "secret", "get"},
				{"-c", configPath, "validate"},
				{"-c", configPath, "vault", "describe"},
				{"-c", configPath, "doctor"},
				{"-c", configPath, "doctor", "--fix"},
				{"-c", configPath, "-v", vaultPath, "secret", "get"},
				{"-c", configPath, "-v", vaultPath, "doctor", "--fix"},
			} {
				if err := os.WriteFile(vaultPath, content, 0600); err != nil {
					t.Fatal(err)
				}
				stdout, stderr, err := runCmdWithEnv(env, args...)
				if got := exitCode(t, err); got != 3 {
					t.Errorf("%v: exit %d, want 3", args, got)
				}
				if out := stdout + stderr; !strings.Contains(out, "format 1") || !strings.Contains(out, upgradeFile) {
					t.Errorf("%v: want a refusal naming format 1 and %s, got:\n%s", args, upgradeFile, out)
				}
				after, err := os.ReadFile(vaultPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(content, after) {
					t.Errorf("%v rewrote the vault", args)
				}
			}
		})
	}
}

// A format 1 vault listed beside a vault that loads stops every command. A
// command that ran without it would answer from the other vault, or write to it.
func TestFormat1Vault_StopsEveryCommandBesideAHealthyVault(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "old.vault")
	oldBytes := format1Vaults(t)["current marker"]
	if err := os.WriteFile(old, oldBytes, 0600); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.vault")
	if _, stderr, err := runCmd("init", "vault", "-v", good); err != nil {
		t.Fatalf("init vault: %v\n%s", err, stderr)
	}
	goodBytes, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	env := doctorEnv(t)

	for _, order := range [][]string{{old, good}, {good, old}} {
		configPath := filepath.Join(dir, "config.yaml")
		writeTestConfig(t, configPath, order)
		for _, args := range [][]string{
			{"doctor"}, {"doctor", "--fix"}, {"validate"}, {"vault", "describe"},
			{"secret", "get"}, {"secret", "get", "TEST_SECRET"},
			{"secret", "store", "NEW_SECRET"}, {"secret", "forget", "TEST_SECRET"},
		} {
			// A value on stdin takes secret store past its empty-value check.
			cmd := exec.Command(binaryPath, append([]string{"-c", configPath}, args...)...)
			cmd.Env = append(filteredEnv(), env...)
			cmd.Stdin = strings.NewReader("value\n")
			combined, err := cmd.CombinedOutput()
			if got := exitCode(t, err); got != 3 {
				t.Errorf("%v: exit %d, want 3", args, got)
			}
			out := string(combined)
			if !strings.Contains(out, "format 1") || !strings.Contains(out, upgradeFile) || !strings.Contains(out, old) {
				t.Errorf("%v: want the refusal naming %s and %s, got:\n%s", args, old, upgradeFile, out)
			}
		}
	}
	// doctor still runs its checks and reports the vault, so --json stays JSON.
	stdout, _, err := runCmdWithEnv(env, "-c", filepath.Join(dir, "config.yaml"), "doctor", "--json")
	if got := exitCode(t, err); got != 3 {
		t.Errorf("doctor --json: exit %d, want 3", got)
	}
	if !json.Valid([]byte(stdout)) || !strings.Contains(stdout, upgradeFile) {
		t.Errorf("doctor --json: want JSON naming %s, got:\n%s", upgradeFile, stdout)
	}

	if after, _ := os.ReadFile(old); string(after) != string(oldBytes) {
		t.Error("the format 1 vault changed")
	}
	if after, _ := os.ReadFile(good); string(after) != string(goodBytes) {
		t.Error("the other vault changed")
	}
}

// require_explicit_vault_upgrade is gone. A config that still asks for it is
// refused; one that sets it to false, as init wrote until 0.14.0, loads.
func TestRemovedUpgradeKey(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.vault")
	if _, stderr, err := runCmd("init", "vault", "-v", good); err != nil {
		t.Fatalf("init vault: %v\n%s", err, stderr)
	}
	write := func(value string) string {
		p := filepath.Join(dir, "config-"+value+".yaml")
		content := "approved_algorithms:\n  - algo: RSA\n    min_bits: 2048\nvault:\n  - " + good +
			"\nbehavior:\n  require_explicit_vault_upgrade: " + value + "\ngpg:\n  program: PATH\n"
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	_, stderr, err := runCmd("-c", write("true"), "vault", "describe")
	if got := exitCode(t, err); got != 2 {
		t.Errorf("true: exit %d, want 2\nstderr: %s", got, stderr)
	}
	if !strings.Contains(stderr, "require_explicit_vault_upgrade") || !strings.Contains(stderr, upgradeFile) {
		t.Errorf("true: want a refusal naming the key and %s, got: %s", upgradeFile, stderr)
	}

	if _, stderr, err := runCmd("-c", write("false"), "vault", "describe"); err != nil {
		t.Errorf("false: want the config to load, got %v\nstderr: %s", err, stderr)
	}
}

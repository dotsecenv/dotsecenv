package main_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/vault"
)

// writeFragmentedVault writes a vault doctor flags for defragmentation: 500
// entries (vault.SmallVaultThreshold) where the value of SPREAD sits 498
// lines after its definition, so the fragmentation ratio is far above 40%.
// Hashes and signatures are placeholders; doctor does not verify them.
func writeFragmentedVault(t *testing.T, path string) {
	t.Helper()
	w, err := vault.NewWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	tick := func() time.Time { at = at.Add(time.Second); return at }
	secret := func(key string) {
		if err := w.AddSecret(vault.Secret{AddedAt: tick(), Hash: "h", Key: key, Signature: "s", SignedBy: "ABC123DEF456"}); err != nil {
			t.Fatal(err)
		}
	}
	value := func(key string) {
		sv := vault.SecretValue{AddedAt: tick(), AvailableTo: []string{"ABC123DEF456"}, Hash: "h", Signature: "s", SignedBy: "ABC123DEF456", Value: "dmFsdWU="}
		if err := w.AddSecretValue(key, sv); err != nil {
			t.Fatal(err)
		}
	}
	secret("SPREAD")
	for i := range (vault.SmallVaultThreshold - 2) / 2 {
		key := fmt.Sprintf("FILLER_%d", i)
		secret(key)
		value(key)
	}
	value("SPREAD")
}

func TestDoctor_FragmentedVault(t *testing.T) {
	t.Run("exits 10 and prints the fix, then --fix defragments", func(t *testing.T) {
		dir := t.TempDir()
		v := filepath.Join(dir, "it's a vault")
		writeFragmentedVault(t, v)
		configPath := writeDoctorConfig(t, dir, v)
		env := doctorEnv(t)

		stdout, stderr, err := runCmdWithEnv(env, "-c", configPath, "doctor", "-v", v)
		if got := exitCode(t, err); got != 10 {
			t.Fatalf("doctor: exit %d, want 10\nstdout: %s\nstderr: %s", got, stdout, stderr)
		}
		want := fmt.Sprintf("Changes required.\nRun: dotsecenv doctor --fix -c '%s' -v '%s'", configPath, strings.ReplaceAll(v, "'", `'\''`))
		if !strings.Contains(stdout, want) {
			t.Errorf("doctor output should contain %q, got:\n%s", want, stdout)
		}

		if _, _, err := runCmdWithEnv(env, "-c", configPath, "doctor", "--json"); exitCode(t, err) != 10 {
			t.Errorf("doctor --json: want exit 10")
		}

		if stdout, stderr, err := runCmdWithEnv(env, "-c", configPath, "doctor", "--fix"); exitCode(t, err) != 0 {
			t.Errorf("doctor --fix: want exit 0, got %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
		}
		if stdout, stderr, err := runCmdWithEnv(env, "-c", configPath, "doctor"); exitCode(t, err) != 0 {
			t.Errorf("doctor after --fix: want exit 0, got %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
		}
	})

	t.Run("-v N --fix changes only vault N", func(t *testing.T) {
		dir := t.TempDir()
		vault1 := filepath.Join(dir, "vault1")
		vault2 := filepath.Join(dir, "vault2")
		writeFragmentedVault(t, vault1)
		writeFragmentedVault(t, vault2)
		before1, err := os.ReadFile(vault1)
		if err != nil {
			t.Fatal(err)
		}
		before2, err := os.ReadFile(vault2)
		if err != nil {
			t.Fatal(err)
		}
		configPath := writeDoctorConfig(t, dir, vault1, vault2)

		if stdout, stderr, err := runCmdWithEnv(doctorEnv(t), "-c", configPath, "doctor", "-v", "2", "--fix"); err != nil {
			t.Fatalf("doctor -v 2 --fix: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
		}

		after1, err := os.ReadFile(vault1)
		if err != nil {
			t.Fatal(err)
		}
		after2, err := os.ReadFile(vault2)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before1, after1) {
			t.Error("vault1 changed; only vault2 was selected")
		}
		if bytes.Equal(before2, after2) {
			t.Error("vault2 is unchanged; --fix should have defragmented it")
		}
	})
}

package gpg

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakePinentry answers every passphrase prompt from the file next to it, or
// cancels the prompt when that file holds "cancel". Like a real pinentry it
// takes the repeated passphrase in the same dialog. It logs each dialog.
const fakePinentry = `#!/bin/sh
dir=$(dirname "$0")
repeat=
echo "OK ready"
while read -r cmd rest; do
  case "$cmd" in
    SETDESC) desc=$rest; echo OK ;;
    SETREPEAT) repeat=1; echo OK ;;
    GETPIN)
      echo "GETPIN $desc" >> "$dir/pinentry.log"
      answer=$(cat "$dir/pinentry.answer")
      if [ "$answer" = cancel ]; then
        echo "ERR 83886179 Operation cancelled <Pinentry>"
      else
        [ -n "$repeat" ] && echo "S PIN_REPEATED"
        echo "D $answer"
        echo OK
      fi ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
`

// TestCreatePostQuantumKey_RealGPG runs the whole creation sequence against
// the gpg on PATH. It needs GnuPG 2.5.25 or later and is skipped otherwise.
func TestCreatePostQuantumKey_RealGPG(t *testing.T) {
	previous := GetGPGProgram()
	t.Cleanup(func() { setGPGProgramInternal(previous) })
	if err := ValidateAndSetGPGProgram("PATH"); err != nil || !SupportsPostQuantum() {
		t.Skip("needs GnuPG 2.5.25 or later on PATH")
	}
	// A short path: gpg-agent's socket lives here when /run/user is absent.
	home, err := os.MkdirTemp("", "dse")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("gpgconf", "--kill", "all").Run()
		_ = os.RemoveAll(home)
	})
	t.Setenv("GNUPGHOME", home)

	pinentry := filepath.Join(home, "pinentry")
	answer := filepath.Join(home, "pinentry.answer")
	write := func(path, content string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	write(pinentry, fakePinentry, 0o700)
	write(filepath.Join(home, "gpg-agent.conf"), "pinentry-program "+pinentry+"\n", 0o600)

	client := &GPGClient{}
	hasSecretKey := func(email string) bool {
		return Command("--list-secret-keys", email).Run() == nil
	}

	t.Run("without a passphrase", func(t *testing.T) {
		fingerprint, err := client.CreatePostQuantumKey(AlgoED25519MLKEM768, "No Passphrase", "none@example.com", true)
		if err != nil {
			t.Fatalf("CreatePostQuantumKey: %v", err)
		}
		info, err := client.GetPublicKeyInfo(fingerprint)
		if err != nil {
			t.Fatalf("GetPublicKeyInfo: %v", err)
		}
		if !info.CanEncrypt || !info.HasPostQuantumSubkey {
			t.Errorf("key info = %+v, want an encryption-capable post-quantum key", info)
		}
		if unprotected, err := client.HasUnprotectedEncryptionKey(fingerprint); err != nil || !unprotected {
			t.Errorf("HasUnprotectedEncryptionKey = %v, %v; want true", unprotected, err)
		}
	})

	t.Run("with a passphrase from pinentry", func(t *testing.T) {
		write(answer, "correct horse battery staple", 0o600)
		fingerprint, err := client.CreatePostQuantumKey(AlgoP384MLKEM768, "With Passphrase", "protected@example.com", false)
		if err != nil {
			t.Fatalf("CreatePostQuantumKey: %v", err)
		}
		if err := requireProtectedKey(fingerprint); err != nil {
			t.Errorf("requireProtectedKey: %v", err)
		}
		if unprotected, err := client.HasUnprotectedEncryptionKey(fingerprint); err != nil || unprotected {
			t.Errorf("HasUnprotectedEncryptionKey = %v, %v; want false", unprotected, err)
		}
		prompts, _ := os.ReadFile(filepath.Join(home, "pinentry.log"))
		t.Logf("pinentry dialogs during creation: %d\n%s", strings.Count(string(prompts), "GETPIN"), prompts)
	})

	t.Run("a cancelled passphrase prompt removes the key", func(t *testing.T) {
		write(answer, "cancel", 0o600)
		_, err := client.CreatePostQuantumKey(AlgoED25519MLKEM768, "Cancelled", "cancelled@example.com", false)
		if err == nil {
			t.Fatal("want an error when the passphrase prompt is cancelled")
		}
		// gpg exits 0 when the prompt is cancelled, so the agent's own
		// report of the key's protection is what catches this.
		if !strings.Contains(err.Error(), "without a passphrase") || !strings.Contains(err.Error(), "removed from gpg again") {
			t.Errorf("error should report the missing passphrase and the removal, got: %v", err)
		}
		if hasSecretKey("cancelled@example.com") {
			t.Error("the unprotected key is still in gpg")
		}
	})

	t.Run("without pinentry and without --no-passphrase the key is removed", func(t *testing.T) {
		noPinentry := &GPGClient{NoPinentry: true}
		_, err := noPinentry.CreatePostQuantumKey(AlgoED25519MLKEM768, "No Pinentry", "nopinentry@example.com", false)
		if !errors.Is(err, ErrPinentryRequired) {
			t.Fatalf("want ErrPinentryRequired: the passphrase cannot be set without pinentry, got: %v", err)
		}
		if hasSecretKey("nopinentry@example.com") {
			t.Error("the unprotected key is still in gpg")
		}
	})
}

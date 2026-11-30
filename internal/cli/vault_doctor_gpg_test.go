package cli

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/config"
	"github.com/dotsecenv/dotsecenv/pkg/dotsecenv/output"
)

func TestVaultDoctor_ReportsKeyProtectionAndAgentCache(t *testing.T) {
	const fp = "TESTFINGERPRINT"
	for _, tc := range []struct {
		name        string
		unprotected bool
		wantStatus  string
	}{
		{name: "key without passphrase", unprotected: true, wantStatus: "warning"},
		{name: "key with passphrase", wantStatus: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewMockGPGClient()
			client.UnprotectedKey = tc.unprotected
			var stdout, stderr bytes.Buffer
			cli := &CLI{
				config:        config.Config{Login: newTestSignedLogin(t, fp)},
				vaultResolver: NewMockVaultResolver(),
				gpgClient:     client,
				output:        output.NewHandler(&stdout, &stderr, output.WithJSON(true)),
			}
			_ = cli.VaultDoctor(true, false, "", 0)

			var result DoctorResultJSON
			if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
				t.Fatalf("doctor output is not JSON: %v\n%s", err, stdout.String())
			}
			checks := map[string]DoctorCheckJSON{}
			for _, check := range result.Checks {
				checks[check.Name] = check
			}
			if got := checks["gpg_key_protection"].Status; got != tc.wantStatus {
				t.Errorf("gpg_key_protection status = %q, want %q (checks: %+v)", got, tc.wantStatus, result.Checks)
			}
			if got := checks["gpg_agent_cache"].Message; got != "gpg-agent caches passphrases for 600s after last use, 7200s at most" {
				t.Errorf("gpg_agent_cache message = %q", got)
			}
			if tc.unprotected && result.Status == "healthy" {
				t.Errorf("overall status = healthy with a key without passphrase")
			}
		})
	}
}

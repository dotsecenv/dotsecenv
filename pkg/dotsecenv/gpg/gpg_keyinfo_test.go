package gpg

import (
	"slices"
	"testing"
)

func TestEncryptionKeygrips(t *testing.T) {
	// Shape of `gpg --with-colons --with-keygrip --list-secret-keys FPR`:
	// a sign/certify primary key and an encryption subkey.
	listing := `sec:u:4096:1:471D12B05F88BA5F:1700000000:::u:::scESC:::+:::23::0:
fpr:::::::::87E64100EF5A7AB3E416C92A471D12B05F88BA5F:
grp:::::::::111FB0E9885E9F2ABD9129DCA194D6F8EC4940D9:
uid:u::::1700000000::HASH::Test <test@example.com>::::::::::0:
ssb:u:4096:1:ABCDEF0123456789:1700000000::::::e:::+:::23:
fpr:::::::::0000000000000000000000000000ABCDEF0123456789:
grp:::::::::D2E5F96A55897D0ECFECCA3A7ECB1294ADEB2736:
`
	got := encryptionKeygrips(listing)
	want := []string{"D2E5F96A55897D0ECFECCA3A7ECB1294ADEB2736"}
	if !slices.Equal(got, want) {
		t.Fatalf("encryptionKeygrips = %v, want %v", got, want)
	}
}

func TestEncryptionKeygrips_CompositeSubkey(t *testing.T) {
	// gpg 2.5.25 lists an ML-KEM-768+X25519 subkey with two keygrips, one
	// for each half of the secret key.
	listing := `sec:-:255:22:46746E62AE77558D:1797280528:::-:::scESC:::+::ed25519:::0:
grp:::::::::2E806330FA5F6FC741EFB36DE5E4211ED1E270E0:
ssb:-:0:35:7BC7E13978744E0F:1797280528::::::e:::+::mlk768::
grp:::::::::97E1105891547FB2BD390C8E504D3A5DEAC11617,96DC83E373E4F925C75EDAFF02F3DE0584C41C92:
`
	got := encryptionKeygrips(listing)
	want := []string{"97E1105891547FB2BD390C8E504D3A5DEAC11617", "96DC83E373E4F925C75EDAFF02F3DE0584C41C92"}
	if !slices.Equal(got, want) {
		t.Fatalf("encryptionKeygrips = %v, want %v", got, want)
	}
}

func TestKeyinfoProtection(t *testing.T) {
	for _, tc := range []struct{ response, want string }{
		{"S KEYINFO D2E5F96A55897D0ECFECCA3A7ECB1294ADEB2736 D - - 1 P - - -\nOK\n", "P"},
		{"S KEYINFO D2E5F96A55897D0ECFECCA3A7ECB1294ADEB2736 D - - - C - - -\nOK\n", "C"},
		{"S KEYINFO D2E5F96A55897D0ECFECCA3A7ECB1294ADEB2736 T D2760001240100000006 OPENPGP.2 - - - - -\nOK\n", "-"},
		{"ERR 67108891 Not found <GPG Agent>\n", ""},
	} {
		if got := keyinfoProtection(tc.response); got != tc.want {
			t.Errorf("keyinfoProtection(%q) = %q, want %q", tc.response, got, tc.want)
		}
	}
}

func TestGpgconfOption(t *testing.T) {
	listing := `default-cache-ttl:24:0:expire cached PINs after N seconds:3:3:N:600::3600
max-cache-ttl:24:2:set maximum PIN cache lifetime to N seconds:3:3:N:7200::
`
	if got := gpgconfOption(listing, "default-cache-ttl"); got != "3600" {
		t.Errorf("configured value = %q, want 3600", got)
	}
	if got := gpgconfOption(listing, "max-cache-ttl"); got != "7200" {
		t.Errorf("default value = %q, want 7200", got)
	}
	if got := gpgconfOption(listing, "missing"); got != "" {
		t.Errorf("missing option = %q, want empty", got)
	}
}

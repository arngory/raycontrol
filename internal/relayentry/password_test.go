package relayentry

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

// The password is the spec's construction, byte for byte, and changes
// with each of its inputs.
func TestPassword(t *testing.T) {
	id := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	got := Password("2f1c9a7e-5b3d-4e8f-9a6b-0c1d2e3f4a5b", id, "msk")
	m := hmac.New(sha256.New, []byte("2f1c9a7e-5b3d-4e8f-9a6b-0c1d2e3f4a5b"))
	m.Write(append(append([]byte("relay-entry-v1\x00"), id[:]...), "msk"...))
	if want := base64.RawURLEncoding.EncodeToString(m.Sum(nil)); got != want || len(got) != 43 {
		t.Fatalf("%q, want %q", got, want)
	}
	other := id
	other[15] ^= 1
	for name, p := range map[string]string{
		"another secret":  Password("another", id, "msk"),
		"another node_id": Password("2f1c9a7e-5b3d-4e8f-9a6b-0c1d2e3f4a5b", other, "msk"),
		"another relay":   Password("2f1c9a7e-5b3d-4e8f-9a6b-0c1d2e3f4a5b", id, "spb"),
	} {
		if p == got {
			t.Fatalf("%s: the same password", name)
		}
	}
}

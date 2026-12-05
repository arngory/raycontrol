//go:build rulesvector

package rules

import "testing"

// A rulesvector build trusts the vector's TEST key in epoch 0
// (go test -tags rulesvector ./internal/rules).
func TestVectorBuildTakesVector(t *testing.T) {
	if !VectorBuild {
		t.Fatal("not a vector build")
	}
	k := DefaultKeys()
	if k.Epoch() != 0 {
		t.Fatalf("epoch %d", k.Epoch())
	}
	if _, _, err := k.VerifyManifest(readVector(t, ManifestName), vectorSigs(t, k), Accepted{}); err != nil {
		t.Fatal(err)
	}
}

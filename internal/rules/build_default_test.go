//go:build !rulesvector

package rules

import "testing"

// A default build trusts the production key set of epoch 1 and GitHub only:
// the vector, signed in epoch 0 by a key whose secret half is public, never
// verifies in it.
func TestDefaultBuildRefusesVector(t *testing.T) {
	if VectorBuild {
		t.Fatal("a default build is a vector build")
	}
	k := DefaultKeys()
	if k.Epoch() != 1 || len(k.Keys()) != 1 || k.Keys()[0].Line != listsLine1 {
		t.Fatalf("default keys: epoch %d, %+v", k.Epoch(), k.Keys())
	}
	if DefaultSource() != GitHub() || DefaultSource().AllowHTTP {
		t.Fatalf("default source %+v", DefaultSource())
	}
	if _, _, err := k.VerifyManifest(readVector(t, ManifestName), vectorSigs(t, vectorKeys(t, 0)), Accepted{}); err == nil {
		t.Fatal("the default build took the vector")
	}
	// Even with the vector's key in it, epoch 1 refuses epoch 0.
	if (&Mirror{}).keys().Epoch() != 1 {
		t.Fatal("the mirror's default epoch is not 1")
	}
}

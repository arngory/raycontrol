//go:build rulesvector

package rules

import "os"

// VectorBuild: this rayd trusts the TEST-ONLY lists key of niko-routes'
// vectors in epoch 0 and fetches from RAYCONTROL_RULESVECTOR_SOURCE, to try
// a node against the vectors before the lists have a release. Only a build
// by hand makes it (go build -tags rulesvector); the release workflow does
// not, and a default build refuses epoch 0 (build_default_test.go). Such a
// rayd must never serve real users: whatever the throwaway key signs goes
// to its devices.
const VectorBuild = true

// vectorListsLine is keys/TEST-ONLY-lists.pub of niko-routes'
// testdata/vectors/basic (main c4feec2): a throwaway key whose secret half is
// public in that repository.
const vectorListsLine = "RWTP0JFeOWQYKwfXHuAls1V67rgxmyIkXbThAYph/iIx0FbgMIO+s/bJ"

// SourceEnv names the base URL a rulesvector rayd fetches from: it serves
// <base>/info/refs (git smart-HTTP), <base>/<commit>/<name> and
// <base>/timestamp-e0/timestamp.json, plain HTTP allowed.
const SourceEnv = "RAYCONTROL_RULESVECTOR_SOURCE"

// DefaultKeys is the vectors' key set, epoch 0.
func DefaultKeys() KeySet {
	k, err := newKeySet(0, vectorListsLine)
	if err != nil {
		panic(err) // a constant
	}
	return k
}

// DefaultSource is SourceEnv's base, or GitHub without it (where nothing
// of epoch 0 verifies).
func DefaultSource() Source {
	if base := os.Getenv(SourceEnv); base != "" {
		return Source{Raw: base, Git: base, AllowHTTP: true}
	}
	return GitHub()
}

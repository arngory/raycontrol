//go:build !rulesvector

package rules

// VectorBuild is true only in a rayd built by hand with -tags rulesvector
// (build_vector.go): a release build trusts the production lists keys of
// epoch 1 and fetches from GitHub, nothing else.
const VectorBuild = false

// DefaultKeys is the key set the mirror trusts: the production one.
func DefaultKeys() KeySet { return ProductionKeys() }

// DefaultSource is where the mirror fetches: GitHub.
func DefaultSource() Source { return GitHub() }

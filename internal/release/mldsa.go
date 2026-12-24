package release

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/arngory/raycontrol/internal/hybridsig"
)

// SecondSig is the name of the second signature of SHA256SUMS, ML-DSA-65
// beside minisign's (hybrid-sig-v1 §3).
const SecondSig = "SHA256SUMS" + hybridsig.Extension

// The ML-DSA-65 key of releases, PubKey's pair, which the owner made too
// (docs/RELEASE.md); install/bootstrap.sh carries the same line.
//
//go:embed release.mldsa65.pub
var mldsaPub string

// paired are the ML-DSA-65 keys of a signer by its minisign key. A signer
// with none (a test build's) is checked with minisign alone, and its second
// signature is not asked for (§5).
var paired = map[string][]hybridsig.PublicKey{PubKey: {mustKey(mldsaPub)}}

func mustKey(pub string) hybridsig.PublicKey {
	k, err := hybridsig.ParsePublicKey(pub)
	if err != nil {
		panic("release.mldsa65.pub: " + err.Error()) // a build defect
	}
	return k
}

// second is the second signature of a version, nil when there is none: a
// release of before v0.38.0. One that is there and could not be had is an
// error, not a release without it.
func (f *Fetcher) second(ctx context.Context, version, pubKey string) ([]byte, error) {
	if len(paired[pubKey]) == 0 {
		return nil, nil
	}
	// Over MaxFile is the verifier's refusal, not a failed download.
	b, err := f.Get(ctx, version, SecondSig, 8*hybridsig.MaxFile)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return b, err
}

// verifySums checks the signatures of SHA256SUMS and returns the version
// they name: minisign's, and the second one when it is there (second not
// nil) and the signer has a key for it. Step 1 of hybrid-sig-v1 §5: a
// missing one is no refusal, one that does not hold is.
func verifySums(sums, sig, second []byte, pubKey string) (string, error) {
	trusted, err := Verify(sums, sig, pubKey)
	if err != nil {
		return "", unverified{fmt.Errorf("SHA256SUMS: %w", err)}
	}
	if keys := paired[pubKey]; second != nil && len(keys) > 0 {
		if _, err := (hybridsig.Signer{Minisign: []string{pubKey}, MLDSA: keys}).Verify(sums, sig, second); err != nil {
			return "", unverified{fmt.Errorf("%s: %w", SecondSig, err)}
		}
	}
	v, err := VersionOf(trusted)
	if err != nil {
		return "", unverified{err}
	}
	return v, nil
}

// Signatures says which signatures of the release were checked.
func (r Release) Signatures() string {
	if r.Second == nil {
		return "minisign only"
	}
	return "minisign + ML-DSA-65"
}

// signedVersion is the version a release's signed SHA256SUMS names.
func (f *Fetcher) signedVersion(ctx context.Context, version, pubKey string) (string, error) {
	sums, sig, second, err := f.signatures(ctx, version, pubKey)
	if err != nil {
		return "", err
	}
	return verifySums(sums, sig, second, pubKey)
}

// signatures are SHA256SUMS of a version and its signatures, not verified.
func (f *Fetcher) signatures(ctx context.Context, version, pubKey string) (sums, sig, second []byte, err error) {
	if sums, err = f.Get(ctx, version, "SHA256SUMS", 1<<16); err != nil {
		return nil, nil, nil, err
	}
	if sig, err = f.Get(ctx, version, "SHA256SUMS.minisig", 1<<12); err != nil {
		return nil, nil, nil, err
	}
	second, err = f.second(ctx, version, pubKey)
	return sums, sig, second, err
}

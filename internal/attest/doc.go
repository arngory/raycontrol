// Package attest is the pure core of app-attest-v1
// (docs/spec/app-attest-v1.md): it checks an Android key attestation
// chain (§3.5) against Google's roots (§3.6) and status list, and holds
// the binding, the registration challenge and the per-connection proof
// (§3.3, §4.2). It keeps no state, reads no clock, file or network and
// logs nothing: the node's registration endpoints, its state and naive's
// attest.niko.arpa stream call it with what they decided.
//
// The model is Google's Kotlin verifier, github.com/android/keyattestation
// (KeyAttestationCertPath.kt, the KeyDescription parser, RevocationChecker.kt);
// where the code here departs from it, the comment at the check says why.
package attest

# hybrid-sig-v1 test vector

TEST VECTOR, TEST-ONLY KEYS: nobody signs anything real with them. The spec is hybrid-sig-v1, in
raycontrol's docs/spec. raycontrol reads these bytes in internal/hybridsig (TestVector), the client in
libcore/nikosig; both keep a copy of the same files. Made by
`go test ./internal/hybridsig -run TestVector -update` in raycontrol: the keys come from fixed labels, the ML-DSA-65
signatures are randomized, so a new vector changes only them.

## Files

- `message.txt`: X, 46 bytes.
- `message.txt.minisig`: minisign, prehashed (`ED`), trusted comment `hybrid-sig-v1 test vector 1, тест` (37 bytes, UTF-8).
- `message.txt.mldsa65`: the ML-DSA-65 signature file. Published under its key's ID too, it would be named
  `message.txt.0aa4a9f8f88c567c.mldsa65`.
- `test-minisign.pub`: the minisign public key, ID `81E43AFAA798D16C`.
- `test-mldsa65.pub`: the ML-DSA-65 public key, base64 of 1952 bytes, key ID `0aa4a9f8f88c567c`.
- `TEST-ONLY-mldsa65.seed`: the TEST ML-DSA-65 seed (32 bytes, base64), SHA-256 of `hybrid-sig-v1 test vector: ML-DSA-65 seed, TEST ONLY`.
  The minisign key: Ed25519 seed SHA-256 of `hybrid-sig-v1 test vector: minisign Ed25519 seed, TEST ONLY`, key ID the first 8 bytes of SHA-256 of
  `hybrid-sig-v1 test vector: minisign key ID, TEST ONLY`. The other key of `neg-unknown-key.mldsa65` has the all-zero seed.
- `neg-*`: the negative cases below; `cases.json`: all cases, machine-readable.

## Values

Context (11 bytes): `6e696b6f2d7369672d7631`

BLAKE2b-512(X):

```
bee38e024e2b16ada233e524540be93dc1d44bcba0cc1c5396958c401af19ff04a362a43df7db6c09b7f9c43484f7cd8894c47de2227c2f440354cf286314649
```

m = "niko-sig-v1" || 0x00 || BLAKE2b-512(X) || u16 BE len(tc) || tc, 115 bytes:

```
6e696b6f2d7369672d763100bee38e024e2b16ada233e524540be93dc1d44bcb
a0cc1c5396958c401af19ff04a362a43df7db6c09b7f9c43484f7cd8894c47de
2227c2f440354cf28631464900256879627269642d7369672d76312074657374
20766563746f7220312c20d182d0b5d181d182
```

## Cases

The verifier pins `test-minisign.pub` and `test-mldsa65.pub` for the signer; X is `message.txt`.
A verifier with no ML-DSA-65 key pinned reads no `.mldsa65` and takes every case whose minisig is
`message.txt.minisig`.

| Case | .minisig | .mldsa65 | Result | raycontrol |
|---|---|---|---|---|
| both signatures | `message.txt.minisig` | `message.txt.mldsa65` | ok | - |
| no .mldsa65: minisign alone (step 1) | `message.txt.minisig` | absent | ok | - |
| a flipped signature byte | `message.txt.minisig` | `neg-flipped-signature.mldsa65` | signature | `ErrSignature` |
| another trusted comment in .mldsa65 | `message.txt.minisig` | `neg-changed-comment.mldsa65` | comment-mismatch | `ErrCommentMismatch` |
| another trusted comment in both, signed so in .minisig only | `neg-changed-comment-both.minisig` | `neg-changed-comment.mldsa65` | signature | `ErrSignature` |
| a CRLF line | `message.txt.minisig` | `neg-crlf-line.mldsa65` | format | `ErrFormat` |
| an empty .mldsa65 is there | `message.txt.minisig` | `neg-empty.mldsa65` | format | `ErrFormat` |
| a legacy Ed minisig | `neg-legacy-Ed.minisig` | `message.txt.mldsa65` | legacy | `ErrLegacy` |
| a legacy Ed minisig, no .mldsa65 | `neg-legacy-Ed.minisig` | absent | legacy | `ErrLegacy` |
| a key not pinned | `message.txt.minisig` | `neg-unknown-key.mldsa65` | unknown-key | `ErrUnknownKey` |
| an upper-case key ID | `message.txt.minisig` | `neg-uppercase-key-id.mldsa65` | key-id | `ErrKeyID` |

Results: `ok` verifies and returns the trusted comment; `signature`, the ML-DSA-65 signature does not
verify; `comment-mismatch`, the trusted comments of the two files differ; `format`, not the four lines of §3
(an empty file that is there included); `legacy`, a minisign signature not prehashed; `unknown-key`, the
`key:` is not pinned for the signer; `key-id`, the `key:` is not 16 lower-case hex digits (libcore/nikosig:
a format error).

#!/usr/bin/env bash
# The second signature of a release, ML-DSA-65 beside minisign's
# (hybrid-sig-v1): makes FILE.mldsa65 from FILE and FILE.minisig, and checks
# both with the pinned keys before the file is there. release.yml runs it;
# test/install/mldsa.sh tests it with throwaway keys.
#
#   sign-mldsa.sh FILE
#
# Environment:
#   SIGTOOL       scripts/sigtool, built in a job with no key in it
#   MLDSA_SEED    the seed file sigtool keygen wrote, whole
#   MINISIGN_PUB  the minisign public key, its base64 line
#   MLDSA_PUB     the public key's file (internal/release/release.mldsa65.pub)
set -euo pipefail
file="${1:?usage: sign-mldsa.sh FILE}"
: "${SIGTOOL:?SIGTOOL is not set}" "${MINISIGN_PUB:?MINISIGN_PUB is not set}"
MLDSA_PUB="${MLDSA_PUB:-internal/release/release.mldsa65.pub}"

die() { echo "sign-mldsa: $*" >&2; exit 1; }

[ -n "${MLDSA_SEED:-}" ] || die "MLDSA_SEED is not set in the environment release (docs/RELEASE.md): nothing signed"
umask 077
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
printf '%s\n' "$MLDSA_SEED" | tr -d '\r' > "$tmp/seed"
unset MLDSA_SEED
printf 'untrusted comment: minisign public key\n%s\n' "$MINISIGN_PUB" > "$tmp/minisign.pub"
"$SIGTOOL" sign -seed "$tmp/seed" -minisig "$file.minisig" -o "$tmp/sig" "$file"
"$SIGTOOL" verify -minisign-pub "$tmp/minisign.pub" -pub "$MLDSA_PUB" -require \
  -minisig "$file.minisig" -mldsa65 "$tmp/sig" "$file" ||
  die "MLDSA_SEED is not the seed of $MLDSA_PUB, which bootstrap.sh and rayctl pin: nothing signed"
install -m 644 "$tmp/sig" "$file.mldsa65"

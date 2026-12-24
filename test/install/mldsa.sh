#!/usr/bin/env bash
# The second signature of a release (hybrid-sig-v1), as release.yml makes it
# (.github/scripts/sign-mldsa.sh) and as bootstrap.sh checks it with openssl.
# Throwaway keys. Needs minisign and Go; and OpenSSL 3.5 for bootstrap's
# check, or Docker, where it then runs on Debian 13.
#
#   test/install/mldsa.sh
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
# shellcheck source=install/bootstrap.sh
. "$root/install/bootstrap.sh"

failures=0
result() { # WANT GOT NAME
	if [[ $1 == "$2" ]]; then echo "ok   $3: $2"; else
		echo "FAIL $3: $2, want $1"
		failures=$((failures + 1))
	fi
}

# check DIR: bootstrap.sh's functions on the files made below.
check() {
	cd "$1"
	can_mldsa || die "this openssl does not know ML-DSA-65: $(openssl version)"
	local key other name got want rc
	key="$(<a.pub)" other="$(<b.pub)"
	verify() {
		if verify_mldsa "$1" "$2" "$3" "$4"; then echo pass; else echo fail; fi
	}
	result pass "$(verify S S.minisig S.mldsa65 "$key")" "both signatures"
	result fail "$(verify S S.minisig S.mldsa65 "$other")" "another key pinned"
	result fail "$(verify S S.minisig other.mldsa65 "$key")" "signed with another key"
	result fail "$(verify S S.minisig T.mldsa65 "$key")" "of another file"
	result fail "$(verify S v2.minisig S.mldsa65 "$key")" "of another version"
	result pass "$(verify S v2.minisig v2.mldsa65 "$key")" "the other version, its own"
	result fail "$(verify T S.minisig S.mldsa65 "$key")" "changed file"
	: >empty
	head -c 20000 /dev/zero >big
	result fail "$(verify S S.minisig empty "$key")" "empty"
	{ cat S.mldsa65 && echo; } >longer
	result fail "$(verify S S.minisig longer "$key")" "a line more"
	sed 's/$/\r/' S.mldsa65 >crlf
	result fail "$(verify S S.minisig crlf "$key")" "CRLF"
	sed '4s/^\(signature: .\{40\}\)./\1#/' S.mldsa65 >bad
	result fail "$(verify S S.minisig bad "$key")" "not base64"

	# What bootstrap says and does by the server's answer. curl: status
	# $status from GitHub, $mirror from a mirror; 000 is no answer.
	# shellcheck disable=SC2329 # fetch_second calls it
	curl() {
		local out url code=$status four=""
		while (($# > 1)); do
			if [[ $1 == -o ]]; then out=$2; fi
			if [[ $1 == -4 ]]; then four=yes; fi
			shift
		done
		url=$1
		[[ $url == https://m.example/* ]] && code=$mirror
		if [[ $code == 4only ]]; then code=${four:+200}; fi
		[[ ${code:-000} != 000 ]] || return 7
		cp "$file" "$out"
		printf '%s' "$code"
	}
	local status mirror file MIRRORS="https://m.example/" MLDSA_PUBKEY=$key
	while IFS='|' read -r status mirror file want rc name; do
		mkdir -p d && cp S d/SHA256SUMS && cp S.minisig d/SHA256SUMS.minisig
		got=0
		out="$(check_second https://github.example "$PWD/d")" || got=$?
		result "$rc $want" "$got $out" "$name"
	done <<-'END'
		200|000|S.mldsa65|minisign + ML-DSA-65|0|there
		000|200|S.mldsa65|minisign + ML-DSA-65|0|there, by a mirror
		404|000|S|minisign only: the release has no second signature|0|a release without it
		000|404|S|minisign only: the release has no second signature|0|without it, by a mirror
		200|000|other.mldsa65|the release's second signature (ML-DSA-65) does not verify|1|another key's
		200|000|empty|the release's second signature (ML-DSA-65) does not verify|1|empty
		502|000|S|cannot download SHA256SUMS.mldsa65|1|no answer
		4only|000|S.mldsa65|minisign + ML-DSA-65|0|over IPv4 alone
		404|000|big|minisign only: the release has no second signature|0|a large page with the 404
	END
	unset -f curl
	# shellcheck disable=SC2329 # check_second calls it
	can_mldsa() { return 1; }
	# shellcheck disable=SC2329
	fetch_second() { cp other.mldsa65 "$2"; }
	result "minisign only: this openssl cannot check ML-DSA-65" "$(check_second https://github.example "$PWD/d")" "an older openssl"
	[[ $failures -eq 0 ]] || die "$failures checks failed"
	echo "bootstrap's ML-DSA-65: all checks passed ($(openssl version))"
}

if [[ ${1:-} == check ]]; then
	check "$2"
	exit 0
fi

dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
(cd "$root" && CGO_ENABLED=0 go build -trimpath -o "$dir/sigtool" ./scripts/sigtool)
cd "$dir"
minisign -G -W -p k.pub -s k.key >/dev/null
for k in a b; do ./sigtool keygen -seed "$k.seed" -pub "$k.pub" >/dev/null; done
printf 'abc  raycontrol-linux-amd64.tar.gz\n' >S
printf 'abd  raycontrol-linux-amd64.tar.gz\n' >T
for f in S T; do minisign -S -s k.key -m "$f" -t "raycontrol v0.38.0" >/dev/null; done
cp S v2 && minisign -S -s k.key -m v2 -t "raycontrol v0.38.1" >/dev/null

sign() { # SEED PUB FILE
	SIGTOOL="$dir/sigtool" MLDSA_SEED="$(cat "$1")" MINISIGN_PUB="$(sed -n 2p k.pub)" MLDSA_PUB="$2" \
		"$root/.github/scripts/sign-mldsa.sh" "$3"
}
refused() { # WHAT IT SAYS, sign's arguments
	local want=$1 got=signed out
	shift
	if ! out="$(sign "$@" 2>&1)" && grep -Fq -- "$want" <<<"$out" && [[ ! -e $3.mldsa65 ]]; then got=refused; fi
	result refused "$got" "sign: $want"
}
refused "is not set in the environment" /dev/null a.pub S
refused "is not the seed of" b.seed a.pub S
printf "abc\n" >notaseed
if sign notaseed a.pub S >/dev/null 2>&1 || [[ -e S.mldsa65 ]]; then result refused signed "sign: not a seed"; fi
for f in S T v2; do sign a.seed a.pub "$f" >/dev/null; done
cp S other && cp S.minisig other.minisig && sign b.seed b.pub other >/dev/null
sed 's/$/\r/' a.seed >crlf.seed
cp S fromcrlf && cp S.minisig fromcrlf.minisig && sign crlf.seed a.pub fromcrlf >/dev/null
result 1 "$(grep -c '^signature: ' S.mldsa65)" "sign: the file is made"
rm -f ./*.seed k.key
[[ $failures -eq 0 ]] || die "$failures checks failed"

if can_mldsa; then
	"$here/mldsa.sh" check "$dir"
else
	chmod 755 "$dir"
	docker run --rm -v "$root:/src:ro" -v "$dir:/sigs:ro" debian:trixie bash -ec '
		apt-get update -q >/dev/null && apt-get install -y -q --no-install-recommends openssl >/dev/null
		cp -r /sigs /tmp/s && /src/test/install/mldsa.sh check /tmp/s'
fi

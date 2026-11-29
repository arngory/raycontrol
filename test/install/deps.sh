#!/usr/bin/env bash
# Runs the bootstrap's install_deps on the bare base image of DISTRO and
# checks that every command the node needs is there afterwards.
#
#   test/install/deps.sh rocky10
#
# TEST_TRANSPORT=vm (test/vm/README.md): on a throwaway VM of the bench
# made from DISTRO's cloud image as it comes (VM_BARE), not a container of
# the base image; "before" is what that image lacks, read on the VM.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/install/lib.sh
. "$here/lib.sh"

distro=${1:?usage: deps.sh DISTRO}
base=${BASE[$distro]:-}
[[ -n $base ]] || die "unknown distro $distro (${!BASE[*]})"

# shellcheck disable=SC2016
script=$EXTRA_CA_SETUP$APT_MIRROR_SETUP'
set -eu
. /i/bootstrap.sh
before=""
for c in curl openssl nft pkcheck; do command -v "$c" >/dev/null || before="$before $c"; done
install_deps
for c in curl openssl nft pkcheck sha256sum tar base64 mktemp; do
	command -v "$c" >/dev/null || { echo "missing $c" >&2; exit 1; }
done
echo "deps ok: $(nft --version), $(openssl version)"
# A refused host gets back what it had: what was missing is missing again.
remove_deps
for c in $before; do
	if command -v "$c" >/dev/null; then echo "remove_deps left $c" >&2; exit 1; fi
done
echo "removed again:$before"
'
if [[ $TRANSPORT == vm ]]; then
	node="rc-deps-$distro"
	# shellcheck disable=SC2034 # read by test/vm/transport.sh
	VM_BARE=1
	# TEST_KEEP=1 leaves the node for a look (the ssh command it logs).
	if [[ -z ${TEST_KEEP:-} ]]; then
		trap 'node_down "$node"' EXIT
	fi
	node_up "$node" "" "$distro" -v "$(cd "$here/../../install" && pwd):/i:ro"
	log "install_deps on the $distro cloud image"
	node_x "$node" bash -c "$script"
	exit 0
fi

net_args
log "install_deps on $base"
docker run --rm "${NET_ARGS[@]}" -v "$here/../../install:/i:ro" "$base" bash -c "$script"

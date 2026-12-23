#!/usr/bin/env bash
# The relay's entry installed by rayctl on a real systemd host
# (relay-entry-v1 §17): a throwaway VM of the bench (test/vm/README.md,
# rc-t-entry-N, debian13) made a relay by rayctl install -relay, its exit
# and its client in network namespaces of the VM, as test/relay/e2e.sh has
# them (api.test's roles). Not in CI.
#
#   test/vm/bench.sh up && test/relay/entry-vm.sh
#
# What it checks is what no fake host can: the units start in their
# sandboxes and reach each other's files and sockets, and no other's; the
# client reaches the entry under the certificate rayctl made, before and
# after both rotations; the units follow rayspa; an install again keeps
# the entry, updates and rollbacks follow root's settings of now; off leaves the relay as it was, uninstall nothing.
# TEST_KEEP=1 keeps the VM.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
export TEST_TRANSPORT=vm
# shellcheck source=test/install/lib.sh
. "$root/test/install/lib.sh"
# shellcheck disable=SC2034 # transport.sh's
VM_TAG=entry
work="$(mktemp -d)"
cleanup() {
	[[ -n ${TEST_KEEP:-} ]] || node_down entry
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
mkdir "$work/bin"
log "building from $root"
(cd "$root" && export CGO_ENABLED=0 && for c in rayd rayspa rayctl; do go build -trimpath -o "$work/bin/$c" "./cmd/$c"; done &&
	go test -c -o "$work/bin/api.test" ./internal/api)
cp "$here/entry-vm-guest.sh" "$work/bin/"
node_up entry none raycontrol-test:debian13 -v "$work/bin:/opt/rc:ro"
# Not as a child of the control channel's sshd: rayctl install -relay
# looks for the SSH session it runs in, and this one is on AF_VSOCK.
node_x entry systemd-run --quiet --pipe --wait --collect --setenv=HOME=/root bash /opt/rc/entry-vm-guest.sh

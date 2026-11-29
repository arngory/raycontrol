# shellcheck shell=bash
# shellcheck disable=SC2034 # used by the scripts that source this file
# Shared helpers of the install tests. Sourced by prepare.sh, deps.sh, run.sh.

# Base images of the tested systems (docs/decisions.md, R2-1).
declare -A BASE=(
	[debian12]=debian:bookworm
	[debian13]=debian:trixie
	[ubuntu2404]=ubuntu:24.04
	[rocky9]=rockylinux/rockylinux:9
	[rocky10]=rockylinux/rockylinux:10
)

die() {
	echo "install-test: $*" >&2
	exit 1
}

log() { echo "==> $*"; }

# The transport to the node under test. TEST_TRANSPORT unset or docker: a
# systemd container on a Docker network, as CI runs it. vm: a throwaway VM
# of the local bench (test/vm/README.md, test/vm/transport.sh). The
# functions below are the scripts' only way to the node; the docker bodies
# are the commands the scripts ran before the transport existed.
TRANSPORT=${TEST_TRANSPORT:-docker}
case $TRANSPORT in
docker) ;;
vm)
	# shellcheck source=test/vm/transport.sh
	. "$(dirname "${BASH_SOURCE[0]}")/../vm/transport.sh"
	;;
*) die "TEST_TRANSPORT is docker or vm, not $TRANSPORT" ;;
esac

# net_create NET, net_rm NET: the internal network of the nodes and the
# client (none for a VM: the bench's bridge).
net_create() {
	[[ $TRANSPORT == vm ]] && return 0
	docker network create --internal "$1" >/dev/null
}
net_rm() {
	[[ $TRANSPORT == vm ]] && return 0
	docker network rm "$1" >/dev/null 2>&1 || true
}

# node_up NODE NET IMAGE [OPTION...]: a booted node of IMAGE's system;
# OPTIONs of docker run before the image (for a VM, -v SRC:DST:ro only:
# SRC is copied to DST).
node_up() {
	if [[ $TRANSPORT == vm ]]; then
		vm_up "$@"
		return
	fi
	local node=$1 net=$2 image=$3
	shift 3
	docker run -d --name "$node" --hostname node --privileged --cgroupns=private --network "$net" \
		--tmpfs /run --tmpfs /run/lock "$@" "$image" /sbin/init >/dev/null
}

# node_down NODE: the node is gone, if there was one.
node_down() {
	if [[ $TRANSPORT == vm ]]; then
		vm_down "$1"
		return
	fi
	docker rm -f "$1" >/dev/null 2>&1 || true
}

# node_x NODE COMMAND...: COMMAND as root on the node, stdin not passed.
node_x() {
	if [[ $TRANSPORT == vm ]]; then
		vm_x "$@"
		return
	fi
	local node=$1
	shift
	docker exec "$node" "$@"
}

# node_xi NODE COMMAND...: the same with stdin passed.
node_xi() {
	if [[ $TRANSPORT == vm ]]; then
		vm_xi "$@"
		return
	fi
	local node=$1
	shift
	docker exec -i "$node" "$@"
}

# node_cp SRC NODE DST: the directory SRC's content to DST on the node.
node_cp() {
	if [[ $TRANSPORT == vm ]]; then
		vm_cp "$@"
		return
	fi
	node_x "$2" mkdir -p "$3"
	docker cp "$1/." "$2:$3"
}

# node_restart NODE: the node reboots; back when it answers again.
node_restart() {
	if [[ $TRANSPORT == vm ]]; then
		vm_restart "$1"
		return
	fi
	docker restart "$1" >/dev/null
}

# node_ip NODE: the node's address on the network of the client.
node_ip() {
	if [[ $TRANSPORT == vm ]]; then
		vm_ip "$1"
		return
	fi
	docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"
}

# client_run NET IMAGE BIN COMMAND...: COMMAND as a client on the nodes'
# network, BIN at /opt/rc read-only (for a VM: on the host, which is on
# the bench's bridge, in a mount namespace of its own).
client_run() {
	if [[ $TRANSPORT == vm ]]; then
		vm_client "$3" "${@:4}"
		return
	fi
	docker run --rm --network "$1" -v "$3:/opt/rc:ro" "$2" "${@:4}"
}

# net_args fills NET_ARGS for containers that download packages. CI runners
# reach the internet from the default bridge. Behind a proxy that only the
# host reaches, set TEST_PKG_NETWORK=host and TEST_EXTRA_CA to its CA bundle;
# such containers never install firewall rules, so the host network is safe
# there and only there.
net_args() {
	NET_ARGS=()
	if [[ -n ${TEST_PKG_NETWORK:-} ]]; then
		NET_ARGS+=(--network "$TEST_PKG_NETWORK")
	fi
	local v
	for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY; do
		if [[ -n ${!v:-} ]]; then
			NET_ARGS+=(-e "$v=${!v}")
		fi
	done
	if [[ -n ${TEST_EXTRA_CA:-} ]]; then
		NET_ARGS+=(-v "$TEST_EXTRA_CA:/extra-ca.crt:ro")
	fi
	if [[ -n ${TEST_APT_MIRROR:-} ]]; then
		[[ $TEST_APT_MIRROR =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || die "TEST_APT_MIRROR is not a host name"
		NET_ARGS+=(-e "TEST_APT_MIRROR=$TEST_APT_MIRROR")
	fi
}

# APT_MIRROR_SETUP points an Ubuntu image's archive and security pockets at
# TEST_APT_MIRROR, if set: CI sets the runner's own Ubuntu mirror, so that the
# install test does not hang on archive.ubuntu.com when that is out of reach
# from the runners. What the bootstrap installs is the same; only where apt
# fetches it from changes. Debian and Rocky images are left as they are.
# shellcheck disable=SC2016
APT_MIRROR_SETUP='
if [ -n "${TEST_APT_MIRROR:-}" ] && [ -f /etc/apt/sources.list.d/ubuntu.sources ]; then
	sed -i -E "s#https?://(archive|security)\.ubuntu\.com/ubuntu#http://$TEST_APT_MIRROR/ubuntu#g" /etc/apt/sources.list.d/ubuntu.sources
fi
'

# EXTRA_CA_SETUP trusts /extra-ca.crt, if mounted, before anything uses TLS.
# shellcheck disable=SC2016
EXTRA_CA_SETUP='
if [ -f /extra-ca.crt ]; then
	if [ -d /etc/pki/ca-trust/source/anchors ]; then
		cp /extra-ca.crt /etc/pki/ca-trust/source/anchors/ && update-ca-trust
	else
		mkdir -p /usr/local/share/ca-certificates
		cp /extra-ca.crt /usr/local/share/ca-certificates/extra.crt
		# Debian images get ca-certificates with the first install below.
		if command -v update-ca-certificates >/dev/null; then update-ca-certificates >/dev/null; fi
	fi
fi
'

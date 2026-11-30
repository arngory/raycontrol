#!/usr/bin/env bash
# The local QEMU/KVM test bench (test/vm/README.md): a libvirt network,
# isolated unless switched to NAT, a user-space package proxy on the host
# and a long-lived node VM, rc-node, installed from this checkout.
# Everything it creates on qemu:///system is named rc-*; "down" removes all
# of it again.
#
#   test/vm/bench.sh up                  network rc-bench, pool rc-bench, base image, proxy
#   test/vm/bench.sh net [isolated|nat]   the network's mode; with one, switches to it
#   test/vm/bench.sh status
#   test/vm/bench.sh node [reset|destroy] the node VM at 203.0.113.10
#   test/vm/bench.sh device NAME [FILE]   enroll a device on the node, its bundle to FILE (0600)
#   test/vm/bench.sh ssh [COMMAND...]     root on the node, over AF_VSOCK
#   test/vm/bench.sh down [-purge]        remove all of it; -purge the downloads and keys too
#
# No sudo, no host settings: libvirtd makes the bridge and the pool
# directory, the proxy runs as the calling user. One exception, in NAT mode
# alone: libvirt sets net.ipv4.ip_forward to 1 when it starts a NAT
# network and leaves it so. The bench notes the value it found
# ($STATE/ip_forward.before) and, if that was 0, says on "net isolated"
# and "down" that it is still 1 and gives the root command to put it back.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"

URI=qemu:///system
NET=rc-bench
BRIDGE=rcbr0
HOST_IP=203.0.113.1
SUBNET=203.0.113.0/24
POOL=rc-bench
POOL_DIR=/var/lib/libvirt/images/rc-bench
NODE=rc-node
NODE_IP=203.0.113.10
NODE_MAC=52:54:00:72:63:0a
NODE_VCPUS=2
NODE_MEMORY_MIB=2048
NODE_DISK=10G
VSOCK_PORT=2222
PROXY_PORT=3128
# Debian's mirrors for rc-node and the debian throwaway nodes, Ubuntu's
# for the ubuntu2404 ones, Rocky's main server for rocky9 and rocky10
# (test/vm/transport.sh).
PROXY_ALLOW=deb.debian.org,security.debian.org,archive.ubuntu.com,security.ubuntu.com,dl.rockylinux.org
# What the node is installed with (the options of test/install/run.sh).
NODE_DOMAIN=example.test
NODE_ADMIN=192.0.2.1
NODE_SERVICES=${RC_BENCH_SERVICES:-reality,dnstt,masterdns,slipstream}
NODE_USER=bench
# The domains of the bench carry this element: down removes no other.
META_NS=https://github.com/arngory/raycontrol/test/vm

# The base images, one pool volume NAME.qcow2 each: their URLs and hashes
# are pinned in images.lock. rc-node runs on debian13; the others are for
# test/install's throwaway nodes (TEST_TRANSPORT=vm).
IMG_LOCK=$here/images.lock
IMG_NAME=debian13
IMG_VOL=$IMG_NAME.qcow2
# Rocky signs each image's CHECKSUM with the release key of its major
# version: test/vm/keys/RPM-GPG-KEY-Rocky-N as dl.rockylinux.org/pub/rocky
# publishes it, its fingerprint here as rockylinux.org/resources/gpg-key-info
# gives it (and git.rockylinux.org's rocky-release has the same key).
declare -A ROCKY_KEY_FPR=(
	[9]=21CB256AE16FC54C6E652949702D426D350D275D
	[10]=FC226859C0860BF0DDB95B085B106C736FEDFC85
)

STATE=${RC_BENCH_STATE:-$HOME/.local/state/rc-bench}
CACHE=${RC_BENCH_CACHE:-$HOME/.cache/rc-bench}
NODE_STATE=$STATE/node
PROXY_BIN=$STATE/bin/rc-bench-proxy

die() {
	echo "bench: $*" >&2
	exit 1
}
log() { echo "==> $*"; }
v() { virsh -q -c "$URI" "$@"; }

init_state() {
	umask 077
	mkdir -p "$STATE" "$STATE/bin" "$STATE/tmp" "$CACHE"
	chmod 700 "$STATE"
	if [[ ! -f $STATE/id_ed25519 ]]; then
		ssh-keygen -q -t ed25519 -N '' -C rc-bench -f "$STATE/id_ed25519"
	fi
}

# --- network -----------------------------------------------------------------

net_exists() { v net-info "$NET" >/dev/null 2>&1; }
net_active() { [[ $(v net-info "$NET" 2>/dev/null | awk '$1 == "Active:" {print $2}') == yes ]]; }

# net_mode prints the network's mode: isolated (no <forward>), nat, absent,
# or the forward mode of a network that the bench did not make.
net_mode() {
	local fwd
	net_exists || {
		echo absent
		return 0
	}
	fwd="$(v net-dumpxml "$NET" --xpath '//forward/@mode' | sed -n 's/.*mode="\([^"]*\)".*/\1/p')"
	echo "${fwd:-isolated}"
}

# no_dnsmasq fails if libvirt runs a dnsmasq for the bench network.
no_dnsmasq() {
	! pgrep -af dnsmasq | grep -qF "/$NET.conf"
}

# net_xml MODE [UUID MAC] writes the network's definition: isolated (no
# <forward>, DNS off) or nat (<forward mode='nat'/>, libvirt's dnsmasq for
# DNS on $HOST_IP:53); no <dhcp> in either. A switch keeps the UUID and the
# bridge's MAC: with a new MAC the guests' ARP entry for $HOST_IP goes
# stale and they do not reach it for a while.
net_xml() {
	local mode=$1 uuid=${2:-} mac=${3:-}
	{
		echo "<network>"
		echo "  <name>$NET</name>"
		if [[ -n $uuid ]]; then echo "  <uuid>$uuid</uuid>"; fi
		if [[ $mode == nat ]]; then echo "  <forward mode='nat'/>"; fi
		echo "  <bridge name='$BRIDGE' stp='off' delay='0'/>"
		if [[ -n $mac ]]; then echo "  <mac address='$mac'/>"; fi
		if [[ $mode == nat ]]; then echo "  <dns enable='yes'/>"; else echo "  <dns enable='no'/>"; fi
		echo "  <ip address='$HOST_IP' netmask='255.255.255.0'/>"
		echo "</network>"
	} >"$STATE/tmp/net.xml"
}

# net_check MODE: the running network is what MODE makes of it.
net_check() {
	case $1 in
	isolated)
		if ! no_dnsmasq; then
			v net-destroy "$NET" >/dev/null
			die "libvirt started a dnsmasq for $NET: stopped the network again"
		fi
		;;
	nat) ! no_dnsmasq || die "libvirt runs no dnsmasq for $NET: no DNS for the nodes" ;;
	esac
	ip -4 -o addr show dev "$BRIDGE" | grep -qF " $HOST_IP/24 " || die "$BRIDGE does not have $HOST_IP/24"
}

# net_up [MODE] defines the network in MODE (isolated by default) if it
# does not exist and starts it; an existing one keeps its mode.
net_up() {
	local mode=${1:-isolated}
	if ! net_exists; then
		# Somebody else's bridge or route of that name or range: leave it.
		if ip link show "$BRIDGE" >/dev/null 2>&1; then die "a link $BRIDGE exists that is not the bench's"; fi
		if [[ -n $(ip -4 route show "$SUBNET") ]]; then die "the host already routes $SUBNET"; fi
		if [[ $mode == nat ]]; then
			log "network $NET ($BRIDGE, $HOST_IP/24, NAT, DNS on $HOST_IP, no DHCP)"
		else
			log "network $NET ($BRIDGE, $HOST_IP/24, isolated, no DHCP, no DNS)"
		fi
		net_xml "$mode"
		v net-define "$STATE/tmp/net.xml" >/dev/null
	fi
	mode="$(net_mode)"
	if [[ $mode == nat ]]; then forward_note; fi
	[[ $mode == isolated || $mode == nat ]] || die "$NET forwards in mode $mode: not a network of the bench"
	if ! net_active; then
		v net-start "$NET" >/dev/null
	fi
	net_check "$mode"
}

net_down() {
	if net_exists; then
		if net_active; then v net-destroy "$NET" >/dev/null; fi
		v net-undefine "$NET" >/dev/null
		log "network $NET removed"
	fi
	hop_down
}

# A switch of the network's mode needs it destroyed and started again,
# which deletes and makes the bridge anew. A running domain's tap leaves
# the bridge with it and libvirt does not put it back (not at net-start,
# nor by update-device with the same bridge, nor domif-setlink); a change
# of the NIC's bridge does. So the bench's running domains go to a bridge
# of their own for the switch, $NET-hop (${BRIDGE}h, no address), and back
# to $BRIDGE after it, by update-device --live: the guest keeps its NIC,
# its address and its sockets; it is cut off only meanwhile.

# bridge_nics BRIDGE...: "DOMAIN MAC" for each NIC on one of the bridges
# of a running domain. A domain there that is not the bench's stops it.
bridge_nics() {
	local d b m
	while read -r d; do
		[[ -n $d ]] || continue
		for b in "$@"; do
			while read -r m; do
				[[ -n $m ]] || continue
				ours "$d" || die "$d is on $b and not a domain of the bench: a switch would cut it off"
				echo "$d $m"
			done < <(v dumpxml "$d" --xpath "//devices/interface[@type='bridge'][source/@bridge='$b']/mac/@address" |
				sed -n 's/.*address="\([^"]*\)".*/\1/p')
		done
	done < <(v list --name)
}

# nic_move DOMAIN MAC BRIDGE: the NIC on BRIDGE, live.
nic_move() {
	local d=$1 m=$2 b=$3
	v dumpxml "$d" --xpath "//devices/interface[mac/@address='$m']" |
		sed "s#<source bridge=\"[^\"]*\"/>#<source bridge=\"$b\"/>#" >"$STATE/tmp/nic.xml"
	grep -qF "<source bridge=\"$b\"/>" "$STATE/tmp/nic.xml" || die "$d: no NIC $m of type bridge"
	v update-device "$d" "$STATE/tmp/nic.xml" --live >/dev/null || die "$d: NIC $m not moved to $b"
}

hop_up() {
	local hop=$NET-hop hbr=${BRIDGE}h
	if ! v net-info "$hop" >/dev/null 2>&1; then
		if ip link show "$hbr" >/dev/null 2>&1; then die "a link $hbr exists that is not the bench's"; fi
		cat >"$STATE/tmp/hop.xml" <<-EOF
			<network>
			  <name>$hop</name>
			  <bridge name='$hbr' stp='off' delay='0'/>
			  <dns enable='no'/>
			</network>
		EOF
		v net-define "$STATE/tmp/hop.xml" >/dev/null
	fi
	if [[ $(v net-info "$hop" | awk '$1 == "Active:" {print $2}') != yes ]]; then
		v net-start "$hop" >/dev/null
	fi
}

hop_down() {
	local hop=$NET-hop
	v net-info "$hop" >/dev/null 2>&1 || return 0
	if [[ $(v net-info "$hop" | awk '$1 == "Active:" {print $2}') == yes ]]; then v net-destroy "$hop" >/dev/null; fi
	v net-undefine "$hop" >/dev/null
}

# net_switch MODE: the network destroyed and started again in MODE, the
# bench's running domains on it moved over (above), the proxy restarted:
# it is bound to the bridge (SO_BINDTODEVICE), which is a new link after.
# Run again after a failure, it takes up the NICs left on the hop bridge.
net_switch() {
	local mode=$1 hbr=${BRIDGE}h nics d m x uuid mac
	nics="$(bridge_nics "$BRIDGE" "$hbr")"
	hop_up
	while read -r d m; do
		[[ -n $d ]] || continue
		nic_move "$d" "$m" "$hbr"
	done <<<"$nics"
	# The marker outlives a failure in between: a run again starts the proxy.
	if proxy_pid >/dev/null; then
		: >"$STATE/proxy.switch"
		proxy_down
	fi
	if [[ $mode == nat ]]; then forward_note; fi
	x="$(v net-dumpxml "$NET")"
	uuid="$(sed -n 's#.*<uuid>\(.*\)</uuid>.*#\1#p' <<<"$x")"
	mac="$(sed -n "s#.*<mac address='\([^']*\)'/>.*#\1#p" <<<"$x" | head -1)"
	if net_active; then v net-destroy "$NET" >/dev/null; fi
	net_xml "$mode" "$uuid" "$mac"
	v net-define "$STATE/tmp/net.xml" >/dev/null
	v net-start "$NET" >/dev/null
	net_check "$mode"
	while read -r d m; do
		[[ -n $d ]] || continue
		nic_move "$d" "$m" "$BRIDGE"
		log "$d: NIC $m back on $BRIDGE"
	done <<<"$nics"
	hop_down
	if [[ -f $STATE/proxy.switch ]]; then
		proxy_up
		rm -f "$STATE/proxy.switch"
	fi
	if [[ $mode == isolated ]]; then forward_warn; fi
}

# forward_note keeps the host's net.ipv4.ip_forward from before the
# bench's first NAT network; forward_warn says it is 1 now if it was 0.
forward_note() {
	[[ -f $STATE/ip_forward.before ]] || cat /proc/sys/net/ipv4/ip_forward >"$STATE/ip_forward.before"
}

forward_warn() {
	if [[ $(cat "$STATE/ip_forward.before" 2>/dev/null) == 0 && $(cat /proc/sys/net/ipv4/ip_forward) == 1 ]]; then
		echo "bench: net.ipv4.ip_forward was 0 before the bench's NAT network; libvirt set it to 1 and it stays so." >&2
		echo "bench: as root, to put it back (when nothing else on this host forwards): sysctl -w net.ipv4.ip_forward=0" >&2
	fi
}

# --- pool and images -----------------------------------------------------------

pool_exists() { v pool-info "$POOL" >/dev/null 2>&1; }
pool_active() { [[ $(v pool-info "$POOL" 2>/dev/null | awk '$1 == "State:" {print $2}') == running ]]; }
vol_exists() { v vol-info --pool "$POOL" "$1" >/dev/null 2>&1; }

pool_up() {
	if ! pool_exists; then
		log "pool $POOL ($POOL_DIR)"
		v pool-define-as "$POOL" dir --target "$POOL_DIR" >/dev/null
		v pool-build "$POOL" >/dev/null
	fi
	if ! pool_active; then v pool-start "$POOL" >/dev/null; fi
}

pool_down() {
	pool_exists || return 0
	if ! pool_active; then v pool-start "$POOL" >/dev/null 2>&1 || true; fi
	if pool_active; then
		local vol
		while read -r vol; do
			[[ -n $vol ]] || continue
			v vol-delete --pool "$POOL" "$vol" >/dev/null
		done < <(v vol-list --pool "$POOL" | awk '{print $1}')
		v pool-destroy "$POOL" >/dev/null
		v pool-delete "$POOL" >/dev/null
	fi
	v pool-undefine "$POOL" >/dev/null
	log "pool $POOL removed"
}

# image_pin NAME reads the URL and hash of NAME from images.lock: a dated
# build of cloud.debian.org with its SHA-512, a dated release of
# cloud-images.ubuntu.com or a versioned release of dl.rockylinux.org
# (pub/ while it is current, vault/ once a newer point release ships) with
# its SHA-256.
image_pin() {
	local name=$1
	read -r IMG_URL IMG_SUM < <(awk -v n="$name" '$1 == n {print $2, $3}' "$IMG_LOCK") ||
		die "no $name in $IMG_LOCK"
	case $IMG_URL in
	https://cloud.debian.org/images/cloud/*/[0-9]*-[0-9]*/*.qcow2)
		[[ $IMG_SUM =~ ^[0-9a-f]{128}$ ]] || die "$IMG_LOCK: no SHA-512 for $name"
		IMG_SUMCMD=sha512sum
		;;
	https://cloud-images.ubuntu.com/releases/*/release-[0-9]*/*.img)
		[[ $IMG_SUM =~ ^[0-9a-f]{64}$ ]] || die "$IMG_LOCK: no SHA-256 for $name"
		IMG_SUMCMD=sha256sum
		;;
	https://dl.rockylinux.org/pub/rocky/[0-9]*.[0-9]*/images/x86_64/Rocky-[0-9]*-GenericCloud-Base-[0-9]*.[0-9]*-[0-9]*.[0-9]*.x86_64.qcow2 | \
		https://dl.rockylinux.org/vault/rocky/[0-9]*.[0-9]*/images/x86_64/Rocky-[0-9]*-GenericCloud-Base-[0-9]*.[0-9]*-[0-9]*.[0-9]*.x86_64.qcow2)
		[[ $IMG_SUM =~ ^[0-9a-f]{64}$ ]] || die "$IMG_LOCK: no SHA-256 for $name"
		IMG_SUMCMD=sha256sum
		;;
	*) die "$IMG_LOCK: $name is not a dated build of cloud.debian.org or cloud-images.ubuntu.com, nor a release of dl.rockylinux.org" ;;
	esac
}

# rocky_signed NAME: the image's CHECKSUM, signed by the Rocky key of its
# major version (test/vm/keys, fingerprint ROCKY_KEY_FPR), names the hash
# that images.lock pins.
rocky_signed() {
	local name=$1 major dir=$CACHE/images/$1 gh st
	major=$(sed -E 's#^.*/Rocky-([0-9]+)-GenericCloud-.*$#\1#' <<<"$IMG_URL")
	local key=$here/keys/RPM-GPG-KEY-Rocky-$major fpr=${ROCKY_KEY_FPR[$major]:-}
	[[ -n $fpr && -f $key ]] || die "$name: no pinned key for Rocky $major"
	curl -fsSL --retry 3 -o "$dir/CHECKSUM" "$IMG_URL.CHECKSUM" || die "cannot download $IMG_URL.CHECKSUM"
	curl -fsSL --retry 3 -o "$dir/CHECKSUM.asc" "$IMG_URL.CHECKSUM.asc" || die "cannot download $IMG_URL.CHECKSUM.asc"
	gh="$(mktemp -d "$STATE/tmp/gnupg.XXXXXX")"
	# The key file holds that key and no other.
	if [[ $(GNUPGHOME=$gh gpg --batch --show-keys --with-colons "$key" 2>/dev/null | awk -F: '$1 == "pub" {n++} $1 == "fpr" && !f {f = $10} END {print n + 0, f}') == "1 $fpr" ]]; then
		GNUPGHOME=$gh gpg --batch --quiet --dearmor -o "$gh/rocky.gpg" "$key"
		st="$(gpgv --status-fd 1 --keyring "$gh/rocky.gpg" "$dir/CHECKSUM.asc" "$dir/CHECKSUM" 2>/dev/null || true)"
	else
		st=wrongkey
	fi
	rm -rf "$gh"
	[[ $st != wrongkey ]] || die "$key is not the key $fpr"
	# VALIDSIG's last field is the primary key's fingerprint.
	awk -v f="$fpr" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && $NF == f {ok = 1} END {exit !ok}' <<<"$st" ||
		die "${IMG_URL##*/}.CHECKSUM: no good signature by $fpr"
	grep -qxF "SHA256 (${IMG_URL##*/}) = $IMG_SUM" "$dir/CHECKSUM" ||
		die "${IMG_URL##*/}: the signed CHECKSUM does not name the hash pinned in $IMG_LOCK"
}

# image_fetch NAME downloads the pinned base image and checks it against
# the hash of images.lock (Debian signs no cloud image; Ubuntu's signature
# is on its SHA256SUMS, which the pin was taken from; Rocky's CHECKSUM is
# checked against its signature first, rocky_signed).
image_fetch() {
	local name=$1
	image_pin "$name"
	local dir=$CACHE/images/$name
	IMG_PATH=$dir/${IMG_URL##*/}
	mkdir -p "$dir"
	if [[ -f $IMG_PATH ]] && echo "$IMG_SUM  $IMG_PATH" | "$IMG_SUMCMD" -c --quiet - >/dev/null 2>&1; then
		return 0
	fi
	case $name in
	rocky*) rocky_signed "$name" ;;
	esac
	log "$name: downloading $IMG_URL"
	curl -fSL --retry 3 -o "$IMG_PATH.part" "$IMG_URL" || die "cannot download $IMG_URL"
	echo "$IMG_SUM  $IMG_PATH.part" | "$IMG_SUMCMD" -c --quiet - || {
		rm -f "$IMG_PATH.part"
		die "${IMG_URL##*/} does not match the hash pinned in $IMG_LOCK"
	}
	mv "$IMG_PATH.part" "$IMG_PATH"
}

# image_up uploads every image of images.lock that the pool lacks.
image_up() {
	local name names
	names="$(awk '$1 !~ /^#/ && NF == 3 {print $1}' "$IMG_LOCK")"
	for name in $names; do
		if vol_exists "$name.qcow2"; then continue; fi
		image_fetch "$name"
		log "$name: uploading to the pool as $name.qcow2"
		v vol-create-as "$POOL" "$name.qcow2" "$(stat -c %s "$IMG_PATH")" --format raw >/dev/null
		v vol-upload --pool "$POOL" "$name.qcow2" "$IMG_PATH"
		v pool-refresh "$POOL" >/dev/null
	done
}

# --- proxy ---------------------------------------------------------------------

# proxy_pid finds the proxy by its name and binary: no pid file to go stale.
proxy_pid() {
	local pid
	for pid in $(pgrep -u "$(id -u)" -x rc-bench-proxy); do
		if [[ $(readlink "/proc/$pid/exe" 2>/dev/null) == "$PROXY_BIN" ]]; then
			echo "$pid"
			return 0
		fi
	done
	return 1
}

proxy_up() {
	local pid
	if pid="$(proxy_pid)"; then
		# A proxy of an older allowlist gives way to this one.
		if tr '\0' '\n' <"/proc/$pid/cmdline" | grep -qxF -- "$PROXY_ALLOW"; then return 0; fi
		log "proxy: the allowlist changed"
		proxy_down
	fi
	log "proxy on $HOST_IP:$PROXY_PORT ($BRIDGE), for $PROXY_ALLOW"
	(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$PROXY_BIN" ./test/vm/proxy)
	setsid "$PROXY_BIN" -listen "$HOST_IP:$PROXY_PORT" -device "$BRIDGE" -sources "$SUBNET" -allow "$PROXY_ALLOW" \
		</dev/null >>"$STATE/proxy.log" 2>&1 &
	for _ in $(seq 50); do
		if ss -Hltn "sport = :$PROXY_PORT" | grep -qF "$HOST_IP%$BRIDGE:$PROXY_PORT"; then return 0; fi
		sleep 0.1
	done
	tail -n 5 "$STATE/proxy.log" >&2
	die "the proxy did not come up"
}

proxy_down() {
	local pid
	if pid="$(proxy_pid)"; then
		kill "$pid"
		for _ in $(seq 50); do
			[[ -d /proc/$pid ]] || break
			sleep 0.1
		done
		log "proxy stopped"
	fi
}

# --- domains -------------------------------------------------------------------

dom_exists() { v dominfo "$1" >/dev/null 2>&1; }
dom_running() { [[ $(v domstate "$1" 2>/dev/null) == running ]]; }
# ours: a domain this bench defined (the name and the metadata element).
ours() { [[ $1 == rc-* ]] && v metadata "$1" "$META_NS" >/dev/null 2>&1; }

dom_down() {
	local d=$1
	dom_exists "$d" || return 0
	ours "$d" || die "$d is not a domain of the bench: left as it is"
	if dom_running "$d"; then v destroy "$d" >/dev/null; fi
	v undefine "$d" --managed-save --nvram --remove-all-storage >/dev/null
	log "domain $d removed"
}

domains_down() {
	local d
	while read -r d; do
		[[ -n $d ]] || continue
		if ours "$d"; then dom_down "$d"; fi
	done < <(v list --all --name)
}

cid() {
	v dumpxml "$NODE" | sed -n "s/.*<cid auto='yes' address='\([0-9]*\)'.*/\1/p" | head -1
}

node_ssh() {
	local c
	c="$(cid)"
	[[ -n $c ]] || die "$NODE has no vsock CID (is it running?)"
	ssh -F "$NODE_STATE/ssh_config" -o "ProxyCommand=socat - VSOCK-CONNECT:$c:$VSOCK_PORT" "$NODE" "$@"
}

# --- the node ------------------------------------------------------------------

# build_node puts what run.sh's BIN_DIR holds into $NODE_STATE/bin: rayd,
# rayspa and rayctl of this checkout; xray built from the pinned fork with
# the go line of go.mod; niko-server and slipstream-server, the pinned
# releases checked against deploy/versions.env.
build_node() {
	local bin=$NODE_STATE/bin c
	mkdir -p "$bin"
	log "building rayd, rayspa, rayctl from $repo ($(git -C "$repo" describe --always --dirty))"
	for c in rayd rayspa rayctl; do
		(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$bin/$c" "./cmd/$c")
	done
	# shellcheck source=deploy/versions.env
	. "$repo/deploy/versions.env"
	# The go line of go.mod, as CI builds it (GOTOOLCHAIN=local there).
	local gov xray=$CACHE/dataplane/xray-$XRAY_COMMIT
	gov="go$(cd "$repo" && go mod edit -json | sed -n 's/^\t"Go": "\(.*\)",\{0,1\}$/\1/p')"
	[[ $gov =~ ^go[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "no go line in go.mod"
	mkdir -p "$CACHE/dataplane" "$CACHE/src"
	if [[ ! -x $xray ]]; then
		log "building xray $XRAY_COMMIT with $gov"
		if [[ ! -d $CACHE/src/xray/.git ]]; then
			git clone -q --filter=blob:none "$XRAY_REPOSITORY" "$CACHE/src/xray"
		fi
		git -C "$CACHE/src/xray" fetch -q origin
		git -C "$CACHE/src/xray" checkout -q --detach "$XRAY_COMMIT"
		(cd "$CACHE/src/xray" && GOTOOLCHAIN=$gov CGO_ENABLED=0 go build -trimpath -o "$xray.part" ./main)
		mv "$xray.part" "$xray"
	fi
	install -m 0755 "$xray" "$bin/xray"
	local f
	f=$CACHE/dataplane/niko-server-$NIKO_SERVER_TAG
	if [[ ! -x $f ]] || ! echo "$NIKO_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - 2>/dev/null; then
		"$repo/scripts/niko-server.sh" amd64 "$f"
	fi
	echo "$NIKO_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - || die "niko-server does not match deploy/versions.env"
	install -m 0755 "$f" "$bin/niko-server"
	f=$CACHE/dataplane/slipstream-server-$SLIPSTREAM_SERVER_TAG
	if [[ ! -x $f ]] || ! echo "$SLIPSTREAM_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - 2>/dev/null; then
		"$repo/scripts/slipstream-server.sh" amd64 "$f"
	fi
	echo "$SLIPSTREAM_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - || die "slipstream-server does not match deploy/versions.env"
	install -m 0755 "$f" "$bin/slipstream-server"
}

# seed_node writes the cloud-init NoCloud seed: the static address, the
# proxy for apt, root's key (key-only), a host key known in advance and
# sshd on AF_VSOCK port $VSOCK_PORT (draft 3 of the plan).
seed_node() {
	local d=$NODE_STATE/seed
	rm -rf "$d" "$NODE_STATE/ssh_host_ed25519_key" "$NODE_STATE/ssh_host_ed25519_key.pub"
	mkdir -p "$d"
	ssh-keygen -q -t ed25519 -N '' -C "$NODE" -f "$NODE_STATE/ssh_host_ed25519_key"
	echo "$NODE $(cut -d' ' -f1,2 "$NODE_STATE/ssh_host_ed25519_key.pub")" >"$NODE_STATE/known_hosts"
	cat >"$NODE_STATE/ssh_config" <<-EOF
		Host $NODE
		  HostName $NODE
		  User root
		  IdentityFile $STATE/id_ed25519
		  IdentitiesOnly yes
		  IdentityAgent none
		  UserKnownHostsFile $NODE_STATE/known_hosts
		  GlobalKnownHostsFile /dev/null
		  HostKeyAlias $NODE
		  StrictHostKeyChecking yes
		  BatchMode yes
		  ConnectTimeout 10
		  ServerAliveInterval 15
		  LogLevel ERROR
	EOF
	cat >"$d/meta-data" <<-EOF
		instance-id: $NODE-$(date +%s)
		local-hostname: node
	EOF
	cat >"$d/network-config" <<-EOF
		version: 2
		ethernets:
		  bench:
		    match:
		      macaddress: "$NODE_MAC"
		    dhcp4: false
		    dhcp6: false
		    accept-ra: false
		    addresses: [$NODE_IP/24]
	EOF
	{
		cat <<-EOF
			#cloud-config
			hostname: node
			manage_etc_hosts: true
			users: []
			disable_root: false
			ssh_pwauth: false
			ssh_authorized_keys:
			  - $(cat "$STATE/id_ed25519.pub")
			ssh_deletekeys: true
			ssh_genkeytypes: [ed25519]
			ssh_keys:
			  ed25519_public: $(cat "$NODE_STATE/ssh_host_ed25519_key.pub")
			  ed25519_private: |
		EOF
		sed 's/^/    /' "$NODE_STATE/ssh_host_ed25519_key"
		cat <<-EOF
			apt:
			  proxy: http://$HOST_IP:$PROXY_PORT
			  https_proxy: http://$HOST_IP:$PROXY_PORT
			package_update: true
			package_upgrade: false
			packages: [nftables, polkitd, curl, openssl, ca-certificates]
			write_files:
			  - path: /etc/ssh/sshd_config.d/10-rc-bench.conf
			    content: |
			      PermitRootLogin prohibit-password
			      PasswordAuthentication no
			      KbdInteractiveAuthentication no
			  - path: /etc/systemd/system/rc-ssh-vsock.socket
			    content: |
			      [Unit]
			      Description=OpenSSH on AF_VSOCK port $VSOCK_PORT (raycontrol VM bench)
			      [Socket]
			      ListenStream=vsock:4294967295:$VSOCK_PORT
			      Accept=yes
			      [Install]
			      WantedBy=sockets.target
			  - path: /etc/systemd/system/rc-ssh-vsock@.service
			    content: |
			      [Unit]
			      Description=OpenSSH connection on AF_VSOCK (raycontrol VM bench)
			      [Service]
			      ExecStart=-/usr/sbin/sshd -i
			      StandardInput=socket
			      RuntimeDirectory=sshd
			      RuntimeDirectoryPreserve=yes
			runcmd:
			  - [systemctl, daemon-reload]
			  - [systemctl, enable, --now, rc-ssh-vsock.socket]
			  - [systemctl, enable, --now, nftables.service]
		EOF
	} >"$d/user-data"
	cloud-localds -N "$d/network-config" "$d/seed.iso" "$d/user-data" "$d/meta-data"
}

# define_node attaches the NIC to the bridge itself (type bridge, not
# network): with type network libvirt keeps a MAC list in
# /var/lib/libvirt/dnsmasq, which is missing on this host and needs root.
define_node() {
	v vol-create-as "$POOL" "$NODE.qcow2" "$NODE_DISK" --format qcow2 \
		--backing-vol "$IMG_VOL" --backing-vol-format qcow2 >/dev/null
	v vol-create-as "$POOL" "$NODE-seed.iso" "$(stat -c %s "$NODE_STATE/seed/seed.iso")" --format raw >/dev/null
	v vol-upload --pool "$POOL" "$NODE-seed.iso" "$NODE_STATE/seed/seed.iso"
	cat >"$STATE/tmp/$NODE.xml" <<-EOF
		<domain type='kvm'>
		  <name>$NODE</name>
		  <metadata><rcb:bench xmlns:rcb='$META_NS'>node</rcb:bench></metadata>
		  <memory unit='MiB'>$NODE_MEMORY_MIB</memory>
		  <currentMemory unit='MiB'>$NODE_MEMORY_MIB</currentMemory>
		  <vcpu>$NODE_VCPUS</vcpu>
		  <os><type arch='x86_64' machine='q35'>hvm</type><boot dev='hd'/></os>
		  <features><acpi/><apic/></features>
		  <cpu mode='host-model'/>
		  <clock offset='utc'/>
		  <on_poweroff>destroy</on_poweroff>
		  <on_reboot>restart</on_reboot>
		  <on_crash>destroy</on_crash>
		  <devices>
		    <disk type='volume' device='disk'>
		      <driver name='qemu' type='qcow2' discard='unmap'/>
		      <source pool='$POOL' volume='$NODE.qcow2'/>
		      <target dev='vda' bus='virtio'/>
		    </disk>
		    <disk type='volume' device='cdrom'>
		      <driver name='qemu' type='raw'/>
		      <source pool='$POOL' volume='$NODE-seed.iso'/>
		      <target dev='sda' bus='sata'/>
		      <readonly/>
		    </disk>
		    <interface type='bridge'>
		      <source bridge='$BRIDGE'/>
		      <mac address='$NODE_MAC'/>
		      <model type='virtio'/>
		    </interface>
		    <!-- Debian's GRUB (BIOS) resets the machine at "Booting" without a VGA. -->
		    <video><model type='vga'/></video>
		    <serial type='pty'/>
		    <console type='pty'><target type='serial'/></console>
		    <vsock model='virtio'><cid auto='yes'/></vsock>
		    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
		    <memballoon model='virtio'/>
		  </devices>
		</domain>
	EOF
	v define "$STATE/tmp/$NODE.xml" >/dev/null
}

wait_ssh() {
	for _ in $(seq 120); do
		if node_ssh true 2>/dev/null; then return 0; fi
		sleep 3
	done
	die "no SSH over vsock to $NODE after 6 minutes (virsh -c $URI console $NODE shows the boot)"
}

# user_services names the services of $NODE_SERVICES as rayctl install
# names them (cmd/rayctl/install.go, installNames), for the bench's user.
user_services() {
	local k kinds names=()
	IFS=, read -ra kinds <<<"$NODE_SERVICES"
	for k in "${kinds[@]}"; do
		case $k in
		dnstt) names+=(dns) ;;
		masterdns) names+=(mdns) ;;
		slipstream) names+=(slip) ;;
		yggdrasil) names+=(ygg) ;;
		api | none | '') ;;
		*) names+=("$k") ;;
		esac
	done
	(IFS=,; echo "${names[*]}")
}

# install_node installs the node the way test/install/run.sh does: the
# local binaries through RAYCONTROL_LOCAL_DIR, -host and -domain without
# Cloudflare, -admin 192.0.2.1, the site's certificate from a throwaway CA.
# What it prints holds the emergency bundle: it goes to install.log (0600).
install_node() {
	local out=$NODE_STATE/install.log
	: >"$out"
	log "waiting for cloud-init in $NODE"
	node_ssh cloud-init status --wait >>"$out" 2>&1 || log "cloud-init reported errors (see $out)"
	node_net "$(net_mode)"
	log "copying the binaries and install/ to $NODE"
	node_ssh 'rm -rf /opt/rc /opt/install && mkdir -p /opt/rc /opt/install'
	tar -C "$NODE_STATE/bin" -cf - . | node_ssh 'tar -C /opt/rc -xf - && chmod -R a+rX,go-w /opt/rc'
	tar -C "$repo/install" -cf - . | node_ssh 'tar -C /opt/install -xf - && chmod -R a+rX,go-w /opt/install'
	log "bootstrap -host $NODE_IP -domain $NODE_DOMAIN -admin $NODE_ADMIN -services $NODE_SERVICES (output in $out)"
	node_ssh "env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -host $NODE_IP -domain $NODE_DOMAIN \
		-admin $NODE_ADMIN -services $NODE_SERVICES" >>"$out" 2>&1 || die "bootstrap failed (see $out)"
	log "the site's certificate from a throwaway CA"
	node_ssh "sh -ec 'cd /root && umask 077
		openssl req -x509 -newkey rsa:4096 -nodes -days 30 -subj /CN=test-root -keyout ca.key -out ca.pem
		openssl req -newkey rsa:4096 -nodes -subj /CN=test-inter -keyout int.key -out int.csr
		printf \"basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\" > int.ext
		openssl x509 -req -in int.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile int.ext -out int.pem
		openssl req -newkey rsa:2048 -nodes -subj /CN=$NODE_DOMAIN -keyout site.key -out site.csr
		printf \"subjectAltName=DNS:$NODE_DOMAIN,DNS:*.$NODE_DOMAIN\nextendedKeyUsage=serverAuth\n\" > site.ext
		openssl x509 -req -in site.csr -CA int.pem -CAkey int.key -CAcreateserial -days 30 -extfile site.ext -out site.crt
		cat site.crt int.pem ca.pem > site.pem
		rayctl service cert site -chain /root/site.pem -key /root/site.key
		rm -f ca.key int.key int.csr site.csr ca.srl int.srl'" >>"$out" 2>&1 || die "the site's certificate (see $out)"
	local svc
	svc=$(user_services)
	node_ssh "rayctl user add $NODE_USER ${svc:+-services $svc} && rayctl apply" >>"$out" 2>&1 ||
		die "rayctl user add (see $out)"
	local u
	for u in rayd rayspa; do
		node_ssh "for i in \$(seq 30); do systemctl is-active --quiet $u && exit 0; sleep 1; done; exit 1" ||
			die "$u is not active on $NODE"
	done
	cp "$STATE/tmp/$NODE.xml" "$NODE_STATE/domain.xml"
	: >"$NODE_STATE/installed"
}

# node_net MODE gives the node the guest side of the network's mode: in
# nat a default route and the resolver on $HOST_IP, in a netplan file of
# the bench's own (/etc/netplan/90-rc-bench.yaml, merged with cloud-init's
# 50-cloud-init.yaml); in isolated neither, the file removed. netplan apply
# runs only when the file changes.
node_net() {
	local mode=$1 yaml="" st
	if [[ $mode == nat ]]; then
		yaml="$(
			cat <<-EOF
				network:
				  version: 2
				  ethernets:
				    bench:
				      match:
				        macaddress: "$NODE_MAC"
				      routes:
				        - to: 0.0.0.0/0
				          via: $HOST_IP
				      nameservers:
				        addresses: [$HOST_IP]
			EOF
		)"
	fi
	st="$(
		node_ssh sh -s <<-EOF
			set -e
			umask 077
			f=/etc/netplan/90-rc-bench.yaml
			cat >"\$f.new" <<'YAML'
			$yaml
			YAML
			if grep -q . "\$f.new"; then
			  if cmp -s "\$f.new" "\$f"; then rm -f "\$f.new"; exit 0; fi
			  mv "\$f.new" "\$f"
			else
			  rm -f "\$f.new"
			  [ -e "\$f" ] || exit 0
			  rm -f "\$f"
			fi
			netplan apply
			echo applied
		EOF
	)" || die "$NODE: the netplan file for $mode"
	if [[ $st == applied ]]; then node_route "$mode"; fi
	if [[ $mode == nat ]]; then node_egress; fi
}

# node_route MODE: the default route that MODE gives, after netplan apply.
node_route() {
	local mode=$1 want="" r
	if [[ $mode == nat ]]; then want="via $HOST_IP"; fi
	for _ in $(seq 20); do
		r="$(node_ssh ip -4 route show default </dev/null)"
		if [[ -z $want && -z $r ]] || [[ -n $want && $r == *"$want "* ]]; then
			log "$NODE: $mode (default route: ${r:-none})"
			return 0
		fi
		sleep 0.5
	done
	die "$NODE: the default route is \"${r:-none}\" after netplan apply, not ${want:-none}"
}

# node_egress: in NAT mode the node resolves a public name through
# $HOST_IP and reaches its port 443. It warns only: the bench works
# without it, the tests that need egress do not.
node_egress() {
	local a
	if ! a="$(node_ssh "getent ahostsv4 deb.debian.org | awk 'NR == 1 {print \$1}'" </dev/null)" || [[ -z $a ]]; then
		echo "bench: $NODE resolves no public name through $HOST_IP (libvirt's dnsmasq for $NET; the host's resolver)" >&2
		return 0
	fi
	if node_ssh "timeout 8 bash -c 'exec 3<>/dev/tcp/$a/443'" </dev/null 2>/dev/null; then
		log "$NODE: egress ok (deb.debian.org is $a, TCP 443 reached)"
	else
		echo "bench: $NODE does not reach $a:443 through the NAT: the host's FORWARD chain (Docker's policy, another firewall) may drop what libvirt's rules accept" >&2
	fi
}

node_info() {
	local route="from this host directly; the bench has no route out"
	if [[ $(net_mode) == nat ]]; then route="from this host directly; NAT: the node's route out goes through this host"; fi
	cat <<-EOF

		rc-node is up: $NODE_IP on $BRIDGE ($route).
		  installed from:  $repo ($(cat "$NODE_STATE/version" 2>/dev/null))
		  services:        $NODE_SERVICES, user "$NODE_USER", domain $NODE_DOMAIN (site cert from a throwaway CA)
		  admin network:   $NODE_ADMIN (SSH over the network needs SPA; the bench uses AF_VSOCK)

		  a device bundle for a client, written 0600 (never printed):
		    $here/bench.sh device NAME [FILE]     (default FILE: $NODE_STATE/devices/NAME.rcdev)
		  probe it from this host:
		    $NODE_STATE/bin/rayctl probe -redact @FILE
		  root on the node (AF_VSOCK, port $VSOCK_PORT):
		    $here/bench.sh ssh [COMMAND...]
		    ssh -F $NODE_STATE/ssh_config -o ProxyCommand='socat - VSOCK-CONNECT:$(cid):$VSOCK_PORT' $NODE
		  reinstall from scratch:  $here/bench.sh node reset
		  destroy the node:        $here/bench.sh node destroy
		  remove the whole bench:  $here/bench.sh down
	EOF
}

node_create() {
	if ! { net_active && pool_active && vol_exists "$IMG_VOL" && proxy_pid >/dev/null; }; then die "the bench is not up: $0 up"; fi
	rm -rf "$NODE_STATE"
	mkdir -p "$NODE_STATE"
	build_node
	git -C "$repo" describe --always --dirty >"$NODE_STATE/version"
	seed_node
	log "domain $NODE ($NODE_VCPUS vCPU, $NODE_MEMORY_MIB MiB, $NODE_DISK over $IMG_VOL)"
	define_node
	v start "$NODE" >/dev/null
	wait_ssh
	install_node
}

cmd_node() {
	init_state
	case ${1:-} in
	"")
		if dom_exists "$NODE"; then
			ours "$NODE" || die "$NODE is not a domain of the bench"
			[[ -f $NODE_STATE/installed ]] || die "$NODE exists but its install did not finish: $0 node reset"
			dom_running "$NODE" || v start "$NODE" >/dev/null
			wait_ssh
			# The network may have switched while it was off.
			node_net "$(net_mode)"
		else
			node_create
		fi
		node_info
		;;
	reset)
		dom_down "$NODE"
		node_create
		node_info
		;;
	destroy)
		dom_down "$NODE"
		rm -rf "$NODE_STATE"
		;;
	*) die "node [reset|destroy]" ;;
	esac
}

cmd_device() {
	local name=${1:?usage: bench.sh device NAME [FILE]} file=${2:-}
	[[ $name =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || die "a device name is lower-case letters, digits and -"
	init_state
	dom_running "$NODE" || die "$NODE is not running: $0 node"
	if [[ -z $file ]]; then
		mkdir -p "$NODE_STATE/devices"
		file=$NODE_STATE/devices/$name.rcdev
	fi
	[[ ! -e $file ]] || die "$file exists"
	# mktemp creates the file 0600 and O_EXCL in one open: a folder's
	# default ACL (one shared with another account) would give a file
	# made by > its own mode and ignore the umask, and a chmod after it
	# leaves a moment in which the file can be opened.
	local part
	part=$(mktemp "$file.XXXXXX") || die "cannot create a file next to $file"
	node_ssh "rayctl device add $NODE_USER $name" | grep -E '^rcdev1:' >"$part" || true
	if [[ ! -s $part ]]; then
		rm -f "$part"
		die "rayctl device add $NODE_USER $name gave no bundle"
	fi
	mv "$part" "$file"
	echo "the bundle of device $name ($NODE_USER) is in $file (0600)"
}

cmd_net() {
	local want=${1:-} have nics d m
	init_state
	have="$(net_mode)"
	if [[ -z $want ]]; then
		echo "network $NET: $have"
		return 0
	fi
	[[ $want == isolated || $want == nat ]] || die "net [isolated|nat]"
	if [[ $have == absent ]]; then
		net_up "$want"
		log "network $NET up ($want); next: $0 up"
		return 0
	fi
	[[ $have == isolated || $have == nat ]] || die "$NET forwards in mode $have: not a network of the bench"
	if [[ $have == "$want" ]] && ! v net-info "$NET-hop" >/dev/null 2>&1; then
		net_up
		if [[ -f $STATE/proxy.switch ]]; then
			proxy_up
			rm -f "$STATE/proxy.switch"
		fi
		log "network $NET: $want already"
		if [[ $want == isolated ]]; then forward_warn; fi
	else
		log "network $NET: $have -> $want"
		net_switch "$want"
	fi
	# The guests: rc-node gets the route and resolver of the mode; a
	# throwaway node keeps those of its seed (test/vm/transport.sh).
	# (ssh reads stdin: the NICs are not read from it.)
	# A die of bridge_nics (a domain not the bench's on the bridge) must
	# end the command: in a process substitution it would not.
	local nic out
	out="$(bridge_nics "$BRIDGE")" || exit 1
	mapfile -t nics <<<"$out"
	for nic in "${nics[@]}"; do
		read -r d m <<<"$nic"
		if [[ $d == "$NODE" && $m == "$NODE_MAC" && -f $NODE_STATE/installed ]]; then
			node_net "$want"
		elif [[ $d == rc-t-* ]]; then
			log "$d keeps the route and resolver of its seed; a new throwaway node gets those of $want"
		fi
	done
}

cmd_up() {
	init_state
	net_up
	proxy_up
	pool_up
	image_up
	log "bench up ($NET: $(net_mode)); next: $0 node"
}

cmd_down() {
	local purge=0
	[[ ${1:-} != -purge ]] || purge=1
	domains_down
	pool_down
	proxy_down
	net_down
	forward_warn
	# ip_forward.before stays (-purge alone removes it): libvirt left the
	# value at 1, and the next NAT network must not take that 1 for the
	# host's own.
	rm -rf "$NODE_STATE" "$STATE/tmp" "$STATE/proxy.switch"
	if [[ $purge == 1 ]]; then
		rm -rf "$STATE" "$CACHE"
		log "removed $STATE and $CACHE"
	fi
	log "bench down"
}

cmd_status() {
	local st=absent
	if net_exists; then
		st=inactive
		if net_active; then st=active; fi
	fi
	if [[ $st != absent ]]; then st="$st, $(net_mode)"; fi
	echo "network $NET: $st"
	if ip -4 -o addr show dev "$BRIDGE" 2>/dev/null | grep -q .; then
		echo "  $BRIDGE: $(ip -4 -o addr show dev "$BRIDGE" | awk '{print $4}' | paste -sd' ')"
	fi
	if no_dnsmasq; then
		echo "  dnsmasq: none"
	elif [[ $(net_mode) == nat ]]; then
		echo "  dnsmasq: running for $NET (DNS on $HOST_IP:53)"
	else
		echo "  dnsmasq: RUNNING for $NET"
	fi
	if v net-info "$NET-hop" >/dev/null 2>&1; then echo "  $NET-hop: left by a switch that failed: $0 net $(net_mode)"; fi
	st=absent
	if pool_exists; then
		st=inactive
		if pool_active; then st=running; fi
	fi
	echo "pool $POOL: $st"
	if pool_active; then v vol-list --pool "$POOL" | awk '{print "  volume " $1}'; fi
	local d
	while read -r d; do
		[[ -n $d ]] || continue
		if ours "$d"; then echo "domain $d: $(v domstate "$d")"; fi
	done < <(v list --all --name)
	local pid
	if pid="$(proxy_pid)"; then
		echo "proxy: pid $pid, $(ss -Hltn "sport = :$PROXY_PORT" | awk '{print $4}' | paste -sd' ')"
	else
		echo "proxy: not running"
	fi
}

# Sourced (a test of bench.sh's own functions, with NET, BRIDGE and the
# addresses set to a network of the test's), it defines them and runs none.
main() {
	case ${1:-} in
	up) cmd_up ;;
	net) shift && cmd_net "$@" ;;
	down) shift && cmd_down "$@" ;;
	status) cmd_status ;;
	node) shift && cmd_node "$@" ;;
	device) shift && cmd_device "$@" ;;
	ssh)
		shift
		init_state
		node_ssh "$@"
		;;
	*) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2 && exit 2 ;;
	esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi

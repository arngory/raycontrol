#!/usr/bin/env bash
# SPA over IPv6 on a throwaway node of the VM bench (test/vm/README.md):
# the knock opens the device's ports to the IPv6 address it came from and
# to no other, the packets that must not open nothing, and the grant ends
# with its TTL. Not in CI.
#
#   test/vm/spa6.sh [-out DIR]
#
# The bench network has no IPv6 (rc-bench: libvirt turns it off on rcbr0,
# disable_ipv6=1, for a network without an IPv6 address), and giving it
# some means redefining the network under rc-node (README). So the client
# is inside the node: a network namespace of its own (rc6), a veth pair
# rc6n/rc6c, the node fd00:7263::1/64 and fe80::1, the client
# fd00:7263::2-::d and fe80::2. Its packets reach the node's perimeter as
# any interface's but lo would: prerouting, the input chain, NFLOG, the
# allow6 set. What this leaves out is the bench bridge, a NIC and NDP over
# it, and a client on another kernel.
#
# The node is rc-t-spa6-N (test/vm/transport.sh), debian13, installed from
# this checkout as test/install/run.sh installs one (-services dnstt, a
# user alice with dns). The knocks: rayctl knock over udp, tls and tcp,
# each from its own address; test/vm/spa6 (Go, this module) for what
# rayctl does not send: a wrong key, a packet two minutes old, a v3 packet
# for another address, a replay from another address, a v2 packet; and
# rayctl knock at a link-local address with a zone (fe80::1%rc6c). Each
# knock is followed by a TCP connection to the subscription's port ("after
# the knock"): from the knocking address it gets through the perimeter
# (an answer or a reset), from any other it is dropped (a timeout); and by
# the allow6 set, read with nft. A refused packet must be in rayspa's
# journal with its reason (rayctl debug on: rayspa logs rejected packets).
#
# The device bundles stay on the node (/root, 0600); the install log in
# DIR (0600, umask 077) holds the emergency bundle; none is printed. The
# EXIT trap removes the node (domain, volumes, lease).
set -euo pipefail
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
export TEST_TRANSPORT=vm
# shellcheck source=test/install/lib.sh
. "$repo/test/install/lib.sh"

out=""
while (($#)); do
	case $1 in
	-out) out=${2:?}; shift 2 ;;
	*) die "spa6: no option $1" ;;
	esac
done
VM_TAG=spa6
STATE=${RC_BENCH_STATE:-$HOME/.local/state/rc-bench}
CACHE=${RC_BENCH_CACHE:-$HOME/.cache/rc-bench}
out=${out:-$STATE/spa6/$(date +%Y%m%d-%H%M%S)}
mkdir -p "$out"
out="$(cd "$out" && pwd)"
node=spa6
# The node's side of the veth pair and the client's addresses.
N6=fd00:7263::1
TTL=20

fails=0
fail() {
	echo "spa6: FAIL: $*" | tee -a "$out/summary.txt" >&2
	fails=$((fails + 1))
}
pass() { echo "spa6: ok: $*" | tee -a "$out/summary.txt"; }
note() { echo "spa6: note: $*" | tee -a "$out/summary.txt"; }

# --- the binaries: rayd, rayspa, rayctl of this checkout, xray and
# niko-server as test/vm/bench.sh node has them (its cache, checked
# against deploy/versions.env where pinned); the knock tool apart.
bin=$out/bin
tools=$out/tools
mkdir -p "$bin" "$tools"
log "spa6: building rayd, rayspa, rayctl and test/vm/spa6 from $repo ($(git -C "$repo" describe --always --dirty))"
for c in rayd rayspa rayctl; do
	(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$bin/$c" "./cmd/$c")
done
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$tools/spa6" ./test/vm/spa6)
# shellcheck source=deploy/versions.env
. "$repo/deploy/versions.env"
f=$CACHE/dataplane/xray-$XRAY_COMMIT
[[ -x $f ]] || die "spa6: no xray $XRAY_COMMIT in $CACHE/dataplane (test/vm/bench.sh node builds it)"
install -m 0755 "$f" "$bin/xray"
f=$CACHE/dataplane/niko-server-$NIKO_SERVER_TAG
echo "$NIKO_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - || die "spa6: niko-server in $CACHE does not match deploy/versions.env"
install -m 0755 "$f" "$bin/niko-server"

cleanup() {
	node_down "$node"
	log "spa6: node removed; results in $out"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

x() { node_x "$node" "$@"; }

node_up "$node" none raycontrol-test:debian13 -v "$bin:/opt/rc:ro" -v "$repo/install:/opt/install:ro" -v "$tools:/opt/spa6:ro"
ip="$(node_ip "$node")"
x timeout 120 systemctl is-system-running --wait >/dev/null || true

log "spa6: bootstrap -host $ip -services dnstt (log in $out/install.log)"
x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -host "$ip" -domain example.test -admin 192.0.2.1 -services dnstt \
	>"$out/install.log" 2>&1 || die "spa6: bootstrap failed (see $out/install.log)"
for u in rayd.service rayspa.service; do
	for _ in $(seq 60); do
		x systemctl is-active --quiet "$u" && continue 2
		sleep 1
	done
	die "spa6: $u is not active"
done
x rayctl user add alice -services dns >>"$out/install.log" 2>&1 || die "spa6: user add alice"
# d1 knocks; d2 is revoked before it does. The bundles stay on the node.
x sh -c 'umask 077; rayctl device add alice d1 | grep -m1 "^rcdev1:" >/root/d1.rcdev' || die "spa6: no bundle for d1"
# shellcheck disable=SC2016 # expands on the node
d2="$(x sh -c 'umask 077; rayctl device add alice d2 | awk "/enrolled/ {print \$2} /^rcdev1:/ {print > \"/root/d2.rcdev\"}"')"
[[ -n $d2 ]] || die "spa6: no device d2"
x rayctl device revoke "$d2" >>"$out/install.log" 2>&1 || die "spa6: rayctl device revoke d2"
# rayspa logs the packets it refuses, with their source, while the debug
# window is open.
x rayctl debug on -for 30m >>"$out/install.log" 2>&1 || die "spa6: rayctl debug on"
for _ in $(seq 30); do
	x systemctl is-active --quiet rayspa.service && break
	sleep 1
done
ports="$(x rayctl ports)"
echo "$ports" >"$out/ports.txt"
sub="$(awk '$3 == "sub" && /after the knock/ {print $2; exit}' <<<"$ports")"
[[ $sub =~ ^[0-9]+$ ]] || die "spa6: no subscription port in rayctl ports (see $out/ports.txt)"
# shellcheck disable=SC2016 # expands on the node
x sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r)"; ss -Hltn' >"$out/node.txt"

# --- the client's namespace.
x sh -ec "
	ip netns add rc6
	ip link add rc6n type veth peer name rc6c netns rc6
	ip link set rc6n addrgenmode none
	ip -n rc6 link set rc6c addrgenmode none
	ip -6 addr add $N6/64 dev rc6n nodad
	ip -6 addr add fe80::1/64 dev rc6n nodad
	ip link set rc6n up
	ip -n rc6 link set lo up
	for a in 2 3 4 5 6 7 8 9 a b c d; do ip -n rc6 -6 addr add fd00:7263::\$a/64 dev rc6c nodad; done
	ip -n rc6 -6 addr add fe80::2/64 dev rc6c nodad
	ip -n rc6 link set rc6c up
	ip -n rc6 -6 route replace $N6/128 dev rc6c src fd00:7263::2
" || die "spa6: the client's namespace"

# The node's address the client knocks at and connects to.
to=$N6

# as SRC COMMAND...: COMMAND in the client's namespace, its connections
# to the node from SRC (the route's source; spa6 -src binds as well; the
# link-local fe80::2 is the only one of its kind there).
as() {
	local src=$1
	shift
	[[ $src != fd00:7263::* ]] || x ip -n rc6 -6 route replace "$N6/128" dev rc6c src "$src"
	x ip netns exec rc6 "$@"
}

# reach SRC: open when a TCP connection from SRC to the subscription's port
# gets through the perimeter (connected, or refused by the node's stack),
# closed when it is dropped (no answer in 3 s).
reach() {
	local r
	r="$(as "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$to/$sub && echo connected" 2>&1)" && { echo open; return; }
	[[ $r == *refused* ]] && { echo open; return; }
	echo closed
}

# granted SRC: allow6 has an element of SRC for the subscription's port.
allow6() { x nft list set inet raycontrol allow6; }
granted() { allow6 | grep -Eq "(^|[ {,])$1 \. tcp \. $sub( |,|$)"; }

# expect_open SRC WHAT / expect_closed SRC WHAT [REASON]: the port and
# allow6 as SRC sees them; REASON is in rayspa's line for a packet from SRC.
expect_open() {
	local r
	r="$(reach "$1")"
	if [[ $r == open ]] && granted "$1"; then pass "$2: open to $1"; else fail "$2: $1 reaches the port: $r, allow6: $(allow6 | tr -s ' \n' ' ')"; fi
}
expect_closed() {
	local r
	r="$(reach "$1")"
	if [[ $r == closed ]] && ! granted "$1"; then pass "$2: closed to $1"; else fail "$2: $1 reaches the port: $r, allow6: $(allow6 | tr -s ' \n' ' ')"; fi
	[[ -n ${3:-} ]] || return 0
	local j
	j="$(x journalctl -u rayspa --no-pager -o cat --since -2min | grep -F 'spa rejected' | grep -F "$1" || true)"
	if [[ $j == *"$3"* ]]; then pass "$2: rayspa refused it: $3"; else fail "$2: no \"spa rejected\" of $1 with \"$3\" in rayspa's journal: ${j:-none}"; fi
}

knock() { # knock SRC CARRIER [BUNDLE]: rayctl knock over IPv6 from SRC
	as "$1" /opt/rc/rayctl knock -addr "$to" -carrier "$2" -ttl "${TTL}s" "@/root/${3:-d1}.rcdev" 2>&1 | tee -a "$out/knock.log"
}
spa6() { # spa6 SRC ARGS...: test/vm/spa6 from SRC
	local src=$1
	shift
	as "$src" /opt/spa6/spa6 -to "$N6" -src "$src" -ttl "${TTL}s" "$@" 2>&1 | tee -a "$out/knock.log"
}

log "spa6: node $ip, $N6 on rc6n; subscription port $sub"
expect_closed fd00:7263::2 "before any knock"

# rayctl knock, each carrier from its own address. With a subscription
# in the bundle, rayctl reports "open" once it fetched it after the knock.
knocked() { # knocked SRC CARRIER: rayctl knock from SRC says "open", and it is
	local k
	k="$(knock "$1" "$2")" || true
	if grep -q '^open: ' <<<"$k"; then pass "rayctl knock -carrier $2: $(grep -m1 '^open: ' <<<"$k")"; else fail "rayctl knock -carrier $2: $k"; fi
	expect_open "$1" "knock over $2"
}
knocked fd00:7263::2 udp
expect_closed fd00:7263::3 "knock over udp, another address of the /64"
knocked fd00:7263::4 tls
knocked fd00:7263::5 tcp
# No IPv4 address got anything: the host on the bridge does not reach it.
if [[ -z $(x nft list set inet raycontrol allow4 | grep -E '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ \.' || true) ]]; then
	pass "allow4 has no element"
else
	fail "allow4: $(x nft list set inet raycontrol allow4 | tr -s ' \n' ' ')"
fi
if timeout 3 bash -c "exec 3<>/dev/tcp/$ip/$sub" 2>/dev/null; then fail "the host reaches $ip:$sub"; else pass "the host's 203.0.113.1 does not reach $ip:$sub"; fi

# What must not open.
k="$(knock fd00:7263::6 udp d2)" && fail "rayctl knock of the revoked d2 succeeded: $k"
expect_closed fd00:7263::6 "revoked device" "does not authenticate"
spa6 fd00:7263::7 -bundle /root/d1.rcdev -wrong-key >/dev/null || fail "spa6 -wrong-key did not send"
expect_closed fd00:7263::7 "wrong key" "does not authenticate"
spa6 fd00:7263::8 -bundle /root/d1.rcdev -age 2m >/dev/null || fail "spa6 -age 2m did not send"
expect_closed fd00:7263::8 "a packet 2 min old" "outside the allowed skew"
spa6 fd00:7263::9 -bundle /root/d1.rcdev -dst fd00:7263::99 >/dev/null || fail "spa6 -dst did not send"
expect_closed fd00:7263::9 "v3 for another address" "for another address"
# The tool's own packets do open (so the refusals above are the node's):
# a valid one from ::a, the same bytes from ::b a replay.
spa6 fd00:7263::a -bundle /root/d1.rcdev -again fd00:7263::b >/dev/null || fail "spa6 -again did not send"
expect_open fd00:7263::a "spa6's packet"
expect_closed fd00:7263::b "the same packet from another address" "nonce already used"
spa6 fd00:7263::c -bundle /root/d1.rcdev -v2 -carrier tcp >/dev/null || fail "spa6 -v2 did not send"
expect_open fd00:7263::c "a v2 packet over the TCP carrier"

# Link-local with a zone: not a production case (a node's address is a
# public one). rayctl takes "-addr fe80::1%rc6c", its v3 packet names
# fe80::1, the address it comes to, and the node opens. rayctl's check
# after it, the subscription, fails on such an address: it puts the zone
# into the URL unescaped ("invalid URL escape"), so rayctl says "did not
# open". Said, not failed.
to=fe80::1%rc6c
k="$(knock fe80::2 udp)" || true
if grep -q '^open: ' <<<"$k"; then pass "rayctl knock at $to: $(grep -m1 '^open: ' <<<"$k")"; else note "rayctl knock at $to: $(tail -1 <<<"$k")"; fi
expect_open fe80::2 "knock at $to"
to=$N6

# The TTL: a grant of TTL s is there TTL - 5 s after the knock, and gone
# TTL + 3 s after it, the port with it.
t0=$(date +%s)
knocked fd00:7263::d udp
until_t() { local n=$(($1 - $(date +%s))); ((n <= 0)) || sleep "$n"; }
until_t $((t0 + TTL - 5))
expect_open fd00:7263::d "$((TTL - 5)) s into a grant of ${TTL}s"
until_t $((t0 + TTL + 3))
expect_closed fd00:7263::d "$((TTL + 3)) s after a knock for ${TTL}s"
for a in fd00:7263::2 fd00:7263::4 fd00:7263::5 fd00:7263::a fd00:7263::c; do
	expect_closed "$a" "after its grant's TTL"
done
if granted fe80::2; then fail "fe80::2 still in allow6 after its grant's TTL"; else pass "after its grant's TTL: fe80::2 not in allow6"; fi

x journalctl -u rayspa --no-pager -o cat --since -10min >"$out/rayspa.log" 2>&1 || true
if ((fails)); then die "spa6: $fails check(s) failed (see $out/summary.txt)"; fi
log "spa6: all checks passed"

#!/usr/bin/env bash
# Installs a node in a systemd container of DISTRO (raycontrol-test:DISTRO
# from prepare.sh) through install/bootstrap.sh and checks it from a second
# container the way a client would. Both sit on an internal Docker network:
# rayspa's table lives in the node container's own network namespace.
#
#   test/install/run.sh debian13 BIN_DIR
#
# BIN_DIR holds rayd, rayspa, rayctl, niko-server and xray (linux/amd64).
# On a cgroup v1 host, TEST_CGROUP_ROOT names a writable cgroup2 mount for
# the container's systemd (systemd 256+ needs cgroup v2). TEST_MEMORY (1g)
# limits the node container's memory, swap included: the units are sized by
# that limit, as systemd takes it (docs/spec/memory-v1.md §4, §7).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=test/install/lib.sh
. "$here/lib.sh"

distro=${1:?usage: run.sh DISTRO BIN_DIR}
bin="$(cd "${2:?usage: run.sh DISTRO BIN_DIR}" && pwd)"
image="raycontrol-test:$distro"
net="rc-test-$distro"
node="rc-node-$distro"
for f in rayd rayspa rayctl niko-server xray; do
	[[ -x $bin/$f ]] || die "$bin/$f is missing"
done
# The cgroup TEST_CGROUP_ROOT mounts for systemd is not the one Docker
# limits: the units would be sized by a limit no one holds them to.
if [[ -n ${TEST_MEMORY:-} && -n ${TEST_CGROUP_ROOT:-} ]]; then
	die "TEST_MEMORY and TEST_CGROUP_ROOT do not go together: Docker's memory limit is not on the cgroup TEST_CGROUP_ROOT gives systemd"
fi
# Both are a container's: a VM's memory is its own.
if [[ $TRANSPORT == vm && -n ${TEST_MEMORY:-}${TEST_CGROUP_ROOT:-} ]]; then
	die "TEST_MEMORY and TEST_CGROUP_ROOT are for containers, not for TEST_TRANSPORT=vm"
fi

x() { node_x "$node" "$@"; }

dump() {
	echo "--- journal" >&2
	x journalctl --no-pager -n 300 -u rayd -u rayspa -u 'niko-*' >&2 || true
	echo "--- failed units" >&2
	x systemctl --failed --no-pager >&2 || true
	# shellcheck disable=SC2016 # expands in the container
	x sh -c 'for u in $(systemctl list-units --failed --plain --no-legend "niko-*" "ray*" | cut -d" " -f1); do systemctl status --no-pager -n 30 "$u"; done' >&2 || true
	echo "--- ruleset" >&2
	x nft list ruleset >&2 || true
}

fail() {
	echo "FAIL ($distro): $*" >&2
	dump
	exit 1
}

cleanup() {
	node_down "$node"
	net_rm "$net"
}
cleanup
# TEST_KEEP=1 leaves the node running for a look inside (docker exec; for
# a VM, the ssh command it logs).
if [[ -z ${TEST_KEEP:-} ]]; then
	trap cleanup EXIT
fi

boot() {
	local state=""
	for _ in $(seq 90); do
		state="$(x systemctl is-system-running 2>/dev/null || true)"
		if [[ $state == running || $state == degraded ]]; then
			return 0
		fi
		sleep 1
	done
	fail "systemd did not come up: ${state:-no answer}"
}

wait_active() {
	local u
	for u in "$@"; do
		for _ in $(seq 30); do
			if x systemctl is-active --quiet "$u"; then
				continue 2
			fi
			sleep 1
		done
		fail "$u is not active"
	done
}

wait_table() {
	for _ in $(seq 10); do
		if x nft list table inet raycontrol >/dev/null 2>&1; then
			return 0
		fi
		sleep 0.5
	done
	fail "rayspa did not restore its table after: $1"
}

# snapshot records what an install may touch, to compare before and after
# rayctl uninstall: users, groups, every file and link under /etc, enabled
# units, the nftables ruleset (without counters), the sysctl values raycontrol
# sets, host firewalls, /var/lib and /usr/local/bin. Files Docker manages and
# the shadow-utils backups (passwd-) are left out.
snapshot() {
	# shellcheck disable=SC2016 # expands in the container
	x sh -c '
	{
		echo "== users"; getent passwd | sort
		echo "== groups"; getent group | sort
		echo "== files"
		find /etc -xdev \( -path /etc/hostname -o -path /etc/hosts -o -path /etc/resolv.conf -o -path /etc/machine-id \
			-o -path /etc/ld.so.cache -o -name "*-" \) -prune -o -type f -print0 | sort -z | xargs -0 sha256sum
		echo "== links"
		find /etc -xdev -type l -printf "%p -> %l\n" | sort
		echo "== units"; systemctl list-unit-files --state=enabled --no-legend | sort
		# Without counters and without the rules of Docker'"'"'s DNS (127.0.0.11),
		# whose ports change with every container start.
		echo "== nft"; nft list ruleset | sed -E "s/counter packets [0-9]+ bytes [0-9]+/counter/" | grep -v 127.0.0.11
		echo "== sysctl"; xargs sysctl < /root/sysctl.keys 2>&1
		echo "== firewalld"; if systemctl is-active --quiet firewalld; then firewall-cmd --list-all-zones; fi
		echo "== ufw"; if command -v ufw >/dev/null; then ufw status verbose; fi
		echo "== var/lib"; ls /var/lib
		echo "== bin"; ls /usr/local/bin
		# Missing on some systems before the install: recorded, not fatal
		# (the status of the last command is the status of the snapshot).
		echo "== libexec"; ls /usr/local/libexec 2>&1 || true
	} > "$1" 2>&1' snapshot "$1"
}

# client runs rayctl probe from another container on the same network.
client() {
	client_run "$net" "$image" "$bin" /opt/rc/rayctl probe "$@"
}

# The test AS database for the hints below, before the node starts: a VM
# gets BIN_DIR as a copy, taken when it starts.
if [[ ! -f $bin/asn-test.mmdb ]] && command -v go >/dev/null; then
	(cd "$here/../.." && go run ./test/install/asndb -o "$bin/asn-test.mmdb" 0.0.0.0/0)
fi
net_create "$net"
cgroup=()
if [[ -n ${TEST_CGROUP_ROOT:-} ]]; then
	mkdir -p "$TEST_CGROUP_ROOT/$node"
	cgroup=(-v "$TEST_CGROUP_ROOT/$node:/sys/fs/cgroup:rw")
fi
memory=()
if [[ -n ${TEST_MEMORY:-} ]]; then
	memory=(--memory "$TEST_MEMORY" --memory-swap "$TEST_MEMORY")
fi
log "$distro: booting the node${TEST_MEMORY:+ (memory $TEST_MEMORY)}"
node_up "$node" "$net" "$image" "${cgroup[@]}" "${memory[@]}" \
	-v "$bin:/opt/rc:ro" -v "$here/../../install:/opt/install:ro"
boot
ip="$(node_ip "$node")"
# shellcheck disable=SC2016 # expands in the container
x sh -c '. /etc/os-release; echo "$PRETTY_NAME, $(systemctl --version | head -1), $(nft --version)"'

# ufw enable writes its rate-limit rules into user6.rules without loading
# them; restarting the unit loads the host's ufw files as a boot does, so
# the snapshot below is a state the host itself would come back to.
case $distro in
ubuntu*) x ufw --force enable >/dev/null && x systemctl restart ufw.service ;;
esac

log "$distro: bootstrap"
# The host as it is before raycontrol: wait for the boot to finish (ufw
# loads its rules from a oneshot unit) and for firewalld to answer.
x timeout 120 systemctl is-system-running --wait >/dev/null || true
# shellcheck disable=SC2016 # expands in the container
x sh -c 'if systemctl is-enabled -q firewalld 2>/dev/null; then for i in $(seq 60); do firewall-cmd --state >/dev/null 2>&1 && break; sleep 1; done; fi'
# The administrator's own shorter TIME_WAIT (spec/conn-limit-v1.md §6.1):
# raycontrol lowers the conntrack times, never raises one, and leaves this
# one as it is, at apply and at uninstall. Its own file, as an
# administrator would have it, so a reboot keeps it.
# A minimal image may have no /etc/sysctl.d yet (rocky9's has none).
x sh -c 'mkdir -p /etc/sysctl.d &&
	echo "net.netfilter.nf_conntrack_tcp_timeout_time_wait = 20" > /etc/sysctl.d/80-admin-conntrack.conf &&
	sysctl -q -p /etc/sysctl.d/80-admin-conntrack.conf' || fail "the administrator's conntrack time"
# The sysctl keys raycontrol sets, from its source, for the snapshots; the
# reserved ports (deploy.ReservePorts) and the conntrack table's keys
# (deploy.Conntrack), which uninstall puts back.
# shellcheck disable=SC2016 # backticks of the Go source, not a command
{
	sed -n '/^const sysctl = `/,/^`/p' "$here/../../internal/deploy/deploy.go" | grep -o '^net\.[a-z0-9_.]*'
	echo net.ipv4.ip_local_reserved_ports
	echo net.ipv4.tcp_mem
	printf 'net.netfilter.nf_conntrack_%s\n' max buckets tcp_timeout_syn_sent tcp_timeout_fin_wait tcp_timeout_time_wait
} | node_xi "$node" sh -c 'cat > /root/sysctl.keys'
snapshot /root/before.snap

log "$distro: host check (R4-24)"
# -check only checks: a host that can run a node, nothing installed after.
out="$(x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -check -host "$ip" -domain example.test -services dnstt 2>&1)" ||
	fail "bootstrap -check on a good host: $out"
echo "$out"
[[ $out == *"ok    nftables: the perimeter table loads"* && $out == *"ok    systemd sandbox"* && $out == *"This host can run a node"* ]] ||
	fail "check report: $out"
x test ! -e /usr/local/bin/rayctl || fail "bootstrap -check installed rayctl"
# Port 443 taken: refused before anything is installed. The holder's
# output goes to a file: over SSH (TEST_TRANSPORT=vm) a background process
# that holds the session's stdout or stderr keeps the command from ending.
x sh -c '/opt/rc/listen tcp:443 udp:443 </dev/null >/run/listen.log 2>&1 & echo $! > /run/listen.pid'
if out="$(x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -host "$ip" -domain example.test -admin 192.0.2.1 2>&1)"; then
	fail "bootstrap went on with port 443 taken: $out"
fi
[[ $out == *"FAIL  port tcp 443: tcp "*":443 is taken by listen"* && $out == *"this host cannot run a node"* ]] || fail "refusal: $out"
for f in /usr/local/bin/rayd /usr/local/bin/rayctl /var/lib/raycontrol /var/lib/raycontrol-install; do
	x test ! -e "$f" || fail "a refused bootstrap left $f"
done
# shellcheck disable=SC2016 # expands in the container
x sh -c 'kill "$(cat /run/listen.pid)"; rm /run/listen.pid /run/listen.log'
# A port chosen with -ports that something holds: the check names it. The
# ports are below the ephemeral range (32768-60999): Docker's embedded DNS
# on 127.0.0.11 listens on a random port there, and once took one of these.
x sh -c '/opt/rc/listen udp:23050 </dev/null >/run/listen.log 2>&1 & echo $! > /run/listen.pid'
if out="$(x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -check -host "$ip" -ports spa=23000-23099,sub=23100 2>&1)"; then
	fail "bootstrap -check passed with a chosen port taken: $out"
fi
[[ $out == *"FAIL  port tcp+udp 23000-23099: spa (-ports): "*"udp "*":23050 is taken by listen"* &&
	$out == *"ok    port tcp+udp 23100: sub (-ports): free"* ]] || fail "chosen ports: $out"
# shellcheck disable=SC2016 # expands in the container
x sh -c 'kill "$(cat /run/listen.pid)"; rm /run/listen.pid /run/listen.log'

# The default services (no -services): REALITY alone, whose site waits for
# a certificate this network cannot get, and the front's config with it.
# The install goes through all the same (up to v0.27.0 systemd-tmpfiles
# stopped it: the front's group came with the front's config only). A
# certificate of a throwaway CA, as ACME's would come, then brings the site,
# REALITY and the front up by themselves, the next apply changes nothing,
# and uninstall leaves the host as it was. One system: the plan is the
# same on all, and the rest of this test installs with -services dnstt.
if [[ $distro == debian13 ]]; then
	log "$distro: the default services, before and after the certificate"
	redact() { sed -E 's/rcdev1:[A-Za-z0-9_-]+/rcdev1:<redacted>/g'; }
	out="$(x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -host "$ip" -domain example.test -admin 192.0.2.1 2>&1)" ||
		fail "bootstrap with the default services: $(redact <<<"$out")"
	[[ $out == *"Services: reality. REALITY starts once its certificate is stored"* ]] || fail "default services: $(redact <<<"$out")"
	wait_active rayd.service rayspa.service
	wait_table "the install with the default services"
	[[ $(x id -nG niko-front) == niko-front ]] || fail "the front's user: $(x id niko-front 2>&1)"
	[[ $(x stat -c '%a %U %G' /run/niko/reality-in) == "2750 niko-reality niko-front" ]] ||
		fail "no socket directory of REALITY for the front: $(x ls -l /run/niko)"
	x systemctl is-enabled --quiet niko-front.service || fail "the front's unit is not installed before its config"
	# hy2-obfs needs no certificate: the front comes up with it alone, and
	# stops when it goes, its config with it, and stays so through rayctl
	# apply. The config of before used to stay and start the front without
	# the service's salamander password, again every 2 s, at that apply,
	# an update or a reboot (review of v0.28.0).
	out="$(x rayctl service add hy2-obfs hy2-obfs 2>&1)" || fail "rayctl service add hy2-obfs: $out"
	# Before the apply the front must not fail at every start (restarting
	# every 2 s) for a password its unit does not copy in. From niko-server
	# v0.19.3 there is none to copy: the front reads the devices'
	# salamander passwords from a file of its own (salamander-device-v1),
	# so the service may be routed at once. rayd renders half a second
	# after the change; a failing front's first restart would come 2 s
	# after its failed start.
	sleep 5
	st="$(x systemctl show -p ActiveState,NRestarts niko-front.service | sort | paste -sd' ')"
	if [[ $st != *NRestarts=0* || $st == *ActiveState=failed* || $st == *ActiveState=activating* ]]; then
		fail "the front with a hy2-obfs not applied ($st): $(x journalctl --no-pager -u niko-front -n 5 -o cat)"
	fi
	out="$(x rayctl apply 2>&1)" || fail "rayctl apply with hy2-obfs: $out"
	wait_active niko-hy2-obfs.service niko-front.service
	out="$(x rayctl service del hy2-obfs 2>&1)" || fail "rayctl service del hy2-obfs: $out"
	out="$(x rayctl apply 2>&1)" || fail "rayctl apply without hy2-obfs: $out"
	sleep 3 # an auto-restart comes 2 s after the exit
	st="$(x systemctl show -p ActiveState,SubState,ConditionResult niko-front.service | sort | paste -sd' ')"
	if [[ $st != "ActiveState=inactive ConditionResult=no SubState=dead" ]] || x test -e /var/lib/raycontrol/rendered/front/front.json; then
		fail "the front after its last service went ($st): $(x journalctl --no-pager -u niko-front -n 5 -o cat)"
	fi
	# The site's names from a CA of this test; REALITY takes a chain only
	# as long as a real one.
	x sh -ec 'cd /root && umask 077
		openssl req -x509 -newkey rsa:4096 -nodes -days 2 -subj /CN=test-root -keyout ca.key -out ca.pem
		openssl req -newkey rsa:4096 -nodes -subj /CN=test-inter -keyout int.key -out int.csr
		printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > int.ext
		openssl x509 -req -in int.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile int.ext -out int.pem
		openssl req -newkey rsa:2048 -nodes -subj /CN=example.test -keyout site.key -out site.csr
		printf "subjectAltName=DNS:example.test,DNS:*.example.test\nextendedKeyUsage=serverAuth\n" > site.ext
		openssl x509 -req -in site.csr -CA int.pem -CAkey int.key -CAcreateserial -days 2 -extfile site.ext -out site.crt
		cat site.crt int.pem ca.pem > site.pem' >/dev/null 2>&1 || fail "a certificate for the site"
	out="$(x rayctl service cert site -chain /root/site.pem -key /root/site.key 2>&1)" || fail "rayctl service cert: $out"
	wait_active niko-site.service niko-reality.service niko-front.service
	[[ $(x ss -Hltnp 'sport = :443') == *niko-server* ]] || fail "the front does not listen on TCP 443"
	again="$(x rayctl apply)" || fail "rayctl apply after the certificate"
	if grep -E '^(wrote|restarting)' <<<"$again"; then
		fail "the certificate needed an apply"
	fi
	out="$(x /usr/local/bin/rayctl uninstall -yes 2>&1)" || fail "rayctl uninstall after the default services: $out"
	x sh -c 'rm -f /root/ca.* /root/int.* /root/site.*'
	snapshot /root/after-default.snap
	if ! diff -u <(x cat /root/before.snap) <(x cat /root/after-default.snap) >&2; then
		fail "the host after the default services' uninstall differs from before the install (diff above)"
	fi
	x rm -f /root/after-default.snap
fi

log "$distro: raycontrol v0 in the way (R4-26)"
# What legacy/ray.sh leaves: its settings and CLI, an Xray unit holding TCP
# 443, its port-knocking set in table inet filter. Debian's stock table of
# that name is kept aside: v0 replaced it, and the stock nftables.conf loads
# it again at the next boot.
x sh -c 'nft list table inet filter > /root/stock-filter.nft 2>/dev/null || rm -f /root/stock-filter.nft'
# shellcheck disable=SC2016 # expands in the container
x sh -c '
	mkdir -p /etc/ray-aio /etc/xray
	printf "DOMAIN=\"v0.example.test\"\n" > /etc/ray-aio/install.conf
	printf "#!/bin/bash\nsource /etc/ray-aio/install.conf\n" > /usr/local/bin/raycontrol
	cp /opt/rc/listen /usr/local/bin/xray
	chmod +x /usr/local/bin/raycontrol /usr/local/bin/xray
	echo "{}" > /etc/xray/config.json
	printf "[Service]\nEnvironment=\"LISTEN=tcp:443 udp:8443\"\nExecStart=/usr/local/bin/xray -config /etc/xray/config.json\n[Install]\nWantedBy=multi-user.target\n" \
		> /etc/systemd/system/xray.service
	systemctl daemon-reload && systemctl enable --now xray.service
	nft add table inet filter && nft add set inet filter knock_stage1 "{ type ipv4_addr; }"' >/dev/null 2>&1 || fail "v0 set-up"
if out="$(x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -check -host "$ip" 2>&1)"; then
	fail "bootstrap -check passed with v0 installed: $out"
fi
[[ $out == *"FAIL  raycontrol v0: ray.sh is installed"*"-remove-v0"* ]] || fail "v0 not named: $out"

# The emergency bundle bootstrap prints stays out of the (public) CI log.
# The data plane (xray, niko-server) comes from /opt/rc like a release's;
# one DNS tunnel is set up by the install itself, the other one below.
# -remove-v0 backs v0 up and removes it first.
x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -remove-v0 -host "$ip" -domain example.test -admin 192.0.2.1 -services dnstt |
	sed -E 's/rcdev1:[A-Za-z0-9_-]+/rcdev1:<redacted>/g' || fail "bootstrap"
for f in /etc/ray-aio /usr/local/bin/raycontrol /usr/local/bin/xray /etc/xray /etc/systemd/system/xray.service; do
	x test ! -e "$f" || fail "-remove-v0 left $f"
done
if x nft list set inet filter knock_stage1 >/dev/null 2>&1; then fail "-remove-v0 left the knocking table"; fi
# shellcheck disable=SC2016 # expands in the container
x sh -c 'ls /root/raycontrol-v0-*.tar.gz >/dev/null && rm -f /root/raycontrol-v0-*.tar.gz' || fail "no backup of v0"
x sh -c 'if [ -f /root/stock-filter.nft ]; then nft -f /root/stock-filter.nft; rm -f /root/stock-filter.nft; fi' || fail "stock filter table"
for b in xray niko-server; do
	[[ $(x stat -c '%a %U' "/usr/local/libexec/raycontrol/$b") == "755 root" ]] || fail "$b not installed by bootstrap"
done
wait_active rayd.service rayspa.service
wait_table "rayspa start"
[[ $(x nft list chain inet raycontrol input) == *"policy drop;"* ]] || fail "input chain is not policy drop"
# The sysctl settings work from the install on, not from the next boot.
if x grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control; then
	[[ $(x sysctl -n net.ipv4.tcp_congestion_control) == bbr ]] || fail "sysctl not applied at install"
fi
# The ports the node listens on (SPA's slots, the services') are reserved:
# outgoing connections do not take them (in CI rayspa could not listen on
# a slot one held). rayctl check compares them with rayd's.
reserved() {
	[[ $(x rayctl check 2>&1) == *"ok    reserved ports"* ]] ||
		fail "the node's ports are not reserved $1: $(x sysctl -n net.ipv4.ip_local_reserved_ports 2>&1)"
}
reserved "at install"
# The conntrack table (spec/conn-limit-v1.md §6.1): the module at boot, the
# times lowered, the administrator's shorter TIME_WAIT kept; the size is
# the host's in a container, and rayctl check says so.
conntrack_times() {
	[[ $(x sysctl -n net.netfilter.nf_conntrack_tcp_timeout_syn_sent net.netfilter.nf_conntrack_tcp_timeout_fin_wait \
		net.netfilter.nf_conntrack_tcp_timeout_time_wait | tr '\n' ' ') == "30 30 20 " ]] ||
		fail "the conntrack times $1: $(x sysctl -a 2>/dev/null | grep 'nf_conntrack_tcp_timeout_\(syn_sent\|fin_wait\|time_wait\)')"
}
x grep -qx nf_conntrack /etc/modules-load.d/raycontrol.conf || fail "no nf_conntrack in modules-load.d"
x grep -q 'nf_conntrack_tcp_timeout_syn_sent = 30' /etc/sysctl.d/90-raycontrol-conntrack.conf || fail "no conntrack sysctl file"
if x grep -q time_wait /etc/sysctl.d/90-raycontrol-conntrack.conf; then fail "raycontrol's file sets the administrator's TIME_WAIT"; fi
conntrack_times "at install"
out="$(x rayctl check 2>&1)" || true
# Big enough already (a host with the memory for it), or the container's
# warning: only the host may change it.
[[ $out == *"ok    conntrack table: "* || $out == *"warn  conntrack table: "*"cannot be changed here"* ]] ||
	fail "rayctl check on the conntrack table: $out"

dataplane=(niko-inner.service niko-dns.service niko-mdns.service niko-front.service)
# slipstream (docs/spec/slipstream-v1.md) when BIN_DIR has its server.
slip=""
if [[ -x $bin/slipstream-server ]]; then
	slip=slip
	dataplane+=(niko-slip.service)
else
	log "$distro: no slipstream-server in $bin: slipstream not checked"
fi

log "$distro: DNS tunnels"
x rayctl service add masterdns mdns >/dev/null
if [[ -n $slip ]]; then
	x rayctl service add slipstream slip >/dev/null || fail "service add slipstream"
fi
x rayctl apply || fail "rayctl apply"
wait_active "${dataplane[@]}"
[[ $(x ss -Hulpn 'sport = :53') == *niko-server* ]] || fail "the front does not listen on UDP 53"
# The backend's key: a copy in its runtime directory, for its user only.
[[ $(x stat -c '%a %U' /run/niko/dns/noise.key) == "400 niko-dns" ]] || fail "dnstt key copy is not 0400 niko-dns"
again="$(x rayctl apply)"
if grep -E '^(wrote|restarting)' <<<"$again"; then
	fail "a second apply changed things"
fi

# masterdns's service key changes while the backend runs (niko-server
# v0.13.0): the file it rereads holds the new key and the previous one, and
# the process is the same.
pid="$(x systemctl show -p MainPID --value niko-mdns.service)"
x rayctl service rotate mdns >/dev/null || fail "rayctl service rotate mdns"
for _ in $(seq 20); do
	[[ $(x sh -c 'wc -l < /var/lib/raycontrol/rendered/mdns/service.keys' 2>/dev/null) == 2 ]] && break
	sleep 0.5
done
[[ $(x sh -c 'wc -l < /var/lib/raycontrol/rendered/mdns/service.keys') == 2 ]] || fail "the masterdns keys file after a rotation"
[[ $(x stat -c '%a %G' /var/lib/raycontrol/rendered/mdns/service.keys) == "640 niko-mdns" ]] || fail "masterdns keys file mode"
sleep 12 # the backend rereads it every 5 s, and takes a text read twice
[[ $(x systemctl show -p MainPID --value niko-mdns.service) == "$pid" ]] || fail "masterdns restarted for a new key"
if x journalctl -u niko-mdns.service --no-pager | grep -E 'masterdns keys .* not (taken|read)'; then
	fail "masterdns did not take the keys file"
fi

if [[ -n $slip ]]; then
	# The static server under the backends' sandbox (unix sockets only,
	# no W^X, @system-service): it runs, its key a copy for it alone, its
	# socket in the front's directory, the front connected to it; the
	# devices' keys a file of the front's.
	[[ $(x stat -c '%a %U' /run/niko/slip/key.pem) == "400 niko-slip" ]] || fail "slipstream key copy is not 0400 niko-slip"
	[[ $(x stat -c '%a %U %G' /run/niko/slip-in/packet.sock) == "660 niko-slip niko-front" ]] || fail "slipstream socket: $(x ls -l /run/niko/slip-in)"
	[[ $(x stat -c '%a %G' /var/lib/raycontrol/rendered/front/slip.auth.keys) == "640 niko-front" ]] || fail "the front's slipstream keys file"
	for _ in $(seq 20); do
		[[ $(x journalctl -u niko-slip.service --no-pager) == *'Front connected'* ]] && break
		sleep 0.5
	done
	[[ $(x journalctl -u niko-slip.service --no-pager) == *'Front connected'* ]] || fail "the front did not connect to slipstream"
	[[ $(x rayctl service list) == *"slip"*"pinned key"* ]] || fail "rayctl service list: $(x rayctl service list)"
fi

x rayctl user add alice -services "dns,mdns${slip:+,$slip}" >/dev/null
# export: the subscription's links, audited (P-10).
exported="$(x rayctl user export alice)"
links=2
if [[ -n $slip ]]; then links=3; fi
[[ $(grep -c '^vless://' <<<"$exported") == "$links" ]] || fail "rayctl user export: $exported"
[[ $(x rayctl audit -n 1) == *user.export* ]] || fail "export is not audited"
device() { x rayctl device add alice "$1" | awk '/enrolled/ {id=$2} /^rcdev1:/ {print id, $0}'; }
read -r phone_id phone < <(device phone)
read -r _ laptop < <(device laptop)
[[ $phone == rcdev1:* && $laptop == rcdev1:* ]] || fail "no bundles"

log "$distro: probe from outside"
out="$(client "$phone")" || fail "probe over UDP: $out"
echo "$out"
grep -q '  dns (service' <<<"$out" || fail "no dns profile in the subscription"
x rayctl device revoke "$phone_id"
if out="$(client "$phone")"; then
	fail "revoked device still reaches the node: $out"
fi
client -carrier tcp "$laptop" || fail "probe over the TCP carrier"
# Channel probes (R4-16) after SPA: TCP both ways and the UDP echo, whose
# port SPA opens with the subscription's.
out="$(client -channel "$laptop")" || fail "channel probe: $out"
[[ $out == *"channel udp: 50 sent, 50 back; lost up 0, down 0"* ]] || fail "channel probe over UDP: $out"
[[ $out == *"channel link: "*" connections of this address on 443"* ]] || fail "no link stats: $out"

# Client summaries (R4-21): off until turned on; one report per network a
# day; the node shows networks with fewer than k reports only as a total.
svc="$(sed -n 's/^  dns (service \([0-9]*\))$/\1/p' <<<"$out" | head -1)"
[[ -n $svc ]] || fail "no dns service id in: $out"
report="{\"v\":1,\"net\":\"wifi\",\"obs\":[{\"svc\":$svc,\"result\":\"works\",\"udp\":\"0-1\"}]}"
if out="$(client -report "$report" "$laptop" 2>&1)"; then fail "a report taken while summaries are off: $out"; fi
[[ $out == *"HTTP 404"* ]] || fail "report while off: $out"
x rayctl summary on >/dev/null || fail "rayctl summary on"
out="$(client -report "$report" "$laptop")" || fail "report: $out"
[[ $out == *"report taken"* ]] || fail "report not taken: $out"
if out="$(client -report "$report" "$laptop" 2>&1)"; then fail "a second report the same day was taken: $out"; fi
[[ $out == *"HTTP 429"* ]] || fail "second report: $out"
summary="$(x rayctl summary)"
[[ $summary == *"from smaller networks"*"1 reports"* ]] || fail "rayctl summary: $summary"
# Hints: a test AS database (test/install/asndb) puts this private network in
# AS64512; ten users report from it (a user has one report a network a day,
# from whichever device: alice's second is refused); then the subscription
# carries the hint and rayctl summary shows the network. (The database is
# made at the start, if missing.)
if [[ -f $bin/asn-test.mmdb ]]; then
	x rayctl summary db /opt/rc/asn-test.mmdb >/dev/null || fail "rayctl summary db"
	read -r _ hint < <(device hint0)
	out="$(client -report "$report" "$hint" 2>&1)" || fail "alice's report from AS64512: $out"
	read -r _ hint < <(device hint00)
	if out="$(client -report "$report" "$hint" 2>&1)"; then fail "a second device of the user reported the same day: $out"; fi
	[[ $out == *"HTTP 429"* ]] || fail "a second device of the user: $out"
	for i in $(seq 1 9); do
		x rayctl user add "hint$i" -services dns >/dev/null || fail "rayctl user add hint$i"
		read -r _ hint < <(x rayctl device add "hint$i" phone | awk '/enrolled/ {id=$2} /^rcdev1:/ {print id, $0}')
		out="$(client -report "$report" "$hint" 2>&1)" || fail "report $i from AS64512: $out"
	done
	out="$(client "$laptop")" || fail "probe after the reports: $out"
	[[ $out == *"hints for this network (10 reports in 7 days): order [$svc]"* ]] || fail "no hint in the subscription: $out"
	summary="$(x rayctl summary)"
	[[ $summary == *"AS64512"*"Test Net"*"10 reports"* && $summary == *"operator database"*"raycontrol-test-asn"* ]] ||
		fail "rayctl summary with the test database: $summary"
	x rayctl summary db -remove >/dev/null
	for i in $(seq 1 9); do x rayctl user del "hint$i" >/dev/null || fail "rayctl user del hint$i"; done
else
	log "$distro: no test AS database (no go): hints not checked"
fi
x rayctl summary off >/dev/null

log "$distro: remote API"
x rayctl service add api api >/dev/null
# REALITY with its site and naive behind it: units, users and the naive
# socket directory are installed (no certificate on this network, so the
# processes wait for one) and go away with the uninstall.
x rayctl service add reality reality >/dev/null
x rayctl service add naive naive >/dev/null
# Yggdrasil the same way: its unit waits for the site's certificate (R4-15).
x rayctl service add yggdrasil ygg >/dev/null
# hy2-obfs needs no certificate of the site: it really runs, a niko-server
# backend behind the front's UDP 443 (udpmux, R3-4).
x rayctl service add hy2-obfs hy2o >/dev/null
x rayctl apply >/dev/null || fail "rayctl apply for the API, REALITY, naive, Yggdrasil and Hysteria2"
units="$(x systemctl cat niko-ygg.service)" || fail "no unit for Yggdrasil"
[[ $units == *PrivateNetwork=yes* && $units == *SupplementaryGroups=niko-inner* ]] || fail "the Yggdrasil unit is not unix-only with inner: $units"
# The front reaches each backend's socket through a directory of the
# service user and the front's group, not through the service's group:
# rendered keys and credentials stay out of its reach (S-1).
[[ $(x id -nG niko-front) == niko-front ]] || fail "the front is in other groups: $(x id -nG niko-front)"
for d in ygg-in dns-in reality-in; do
	[[ $(x stat -c '%a %G' "/run/niko/$d") == "2750 niko-front" ]] || fail "no socket directory /run/niko/$d for the front"
done
x runuser -u niko-front -- cat /var/lib/raycontrol/rendered/inner/xray.json >/dev/null 2>&1 && fail "the front reads inner's config"
x runuser -u niko-front -- cat /var/lib/raycontrol/rendered/dns/backend.json >/dev/null 2>&1 && fail "the front reads a backend's config"
# Public peers (R4-18): the unit goes out to the internet with them, and back
# to no network without.
x rayctl service set ygg peers=tls://192.0.2.10:443 >/dev/null || fail "rayctl service set ygg peers"
x rayctl apply >/dev/null || fail "rayctl apply with Yggdrasil peers"
units="$(x systemctl cat niko-ygg.service)"
[[ $units != *PrivateNetwork=yes* && $units == *"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"* && $units == *IPAddressDeny=localhost* ]] ||
	fail "the Yggdrasil unit with peers: $units"
x rayctl service set ygg peers=none >/dev/null
x rayctl apply >/dev/null || fail "rayctl apply without Yggdrasil peers"
[[ $(x systemctl cat niko-ygg.service) == *PrivateNetwork=yes* ]] || fail "the Yggdrasil unit kept its network"
[[ $(x stat -c '%a %U %G' /run/niko/naive-in) == "2750 niko-naive niko-front" ]] || fail "no socket directory for naive (the front passes connections there)"
units="$(x systemctl cat niko-naive.service)" || fail "no unit for naive"
[[ $units == *" -probe 127.0.0.1:"* && $units == *IPAddressAllow=127.0.0.1* ]] || fail "naive does not lead the probe name to the endpoint: $units"
wait_active niko-hy2o.service niko-front.service
[[ $(x ss -Hulpn 'sport = :443') == *niko-server* ]] || fail "the front does not listen on UDP 443"
# The devices' salamander passwords, a file the front rereads in place
# (salamander-device-v1 §4): readable by the front's group, no copy of a
# password of the service's.
[[ $(x stat -c '%a %G' /var/lib/raycontrol/rendered/front/hy2o.salamander.keys) == "640 niko-front" ]] || fail "the front's salamander passwords file is not 0640 niko-front"
x test -e /run/niko/front/hy2o.salamander && fail "a copy of the service's salamander password for the front"
# The traffic limit (spec/traffic-limit-v1.md): the first limit turns
# counting on; inner's Xray gives its users' bytes on its API, the
# Hysteria2 backend on its stats socket, and rayd reads both (the loops
# "traffic <service>"); naive's unit has a stats socket of its own.
log "$distro: remote apply (spec/remote-apply-v1.md)"
# Off by default: refused, nothing requested; the path unit runs, inert.
x systemctl is-active --quiet raycontrol-apply.path || fail "the remote apply's path unit does not run"
out="$(x rayctl apply start 2>&1)" && fail "StartApply taken while off: $out"
[[ $out == *"remote apply is off"* ]] || fail "StartApply while off: $out"
x test -e /var/lib/raycontrol/apply-request && fail "a request written while the remote apply is off"
x rayctl apply remote on >/dev/null || fail "rayctl apply remote on"
[[ $(x stat -c '%U %a' /var/lib/raycontrol-apply/policy.json) == "root 644" ]] || fail "root's option file: $(x ls -l /var/lib/raycontrol-apply)"
# A service with a unit of its own, added through the API: it waits, then
# the root unit applies it (the sandboxed apply: users, units, a group
# for rayd, which restarts).
x rayctl service add hy2-obfs hra >/dev/null || fail "rayctl service add hy2-obfs hra"
[[ $(x rayctl service list) == *"waits for rayctl apply"* ]] || fail "hra does not wait for an apply: $(x rayctl service list)"
out="$(x rayctl apply start 2>&1)" || fail "StartApply: $out"
st=""
for _ in $(seq 1 120); do
	st="$(x rayctl apply status 2>/dev/null)" || true
	[[ $st == *"last       done"* || $st == *"last       failed"* ]] && break
	sleep 1
done
[[ $st == *"last       done"* ]] || fail "the remote apply: $st $(x journalctl --no-pager -u raycontrol-apply -n 40 -o cat)"
wait_active niko-hra.service niko-front.service
waits=""
for _ in $(seq 1 120); do
	waits="$(x rayctl service list 2>/dev/null)" || true
	[[ -n $waits && $waits != *"waits for rayctl apply"* ]] && break
	sleep 1
done
[[ $waits != *"waits for rayctl apply"* ]] || fail "hra still waits after the remote apply: $waits"
# One a minute, counted from the start of the last.
out="$(x rayctl apply start 2>&1)" && fail "a second remote apply within the minute: $out"
[[ $out == *"one remote apply a minute"* ]] || fail "StartApply within the minute: $out"
x rayctl service del hra >/dev/null || fail "rayctl service del hra"
x rayctl apply >/dev/null || fail "rayctl apply without hra"
x rayctl apply remote off >/dev/null || fail "rayctl apply remote off"

log "$distro: traffic limit"
x rayctl user limit alice 50G >/dev/null 2>&1 || fail "rayctl user limit"
usage="$(x rayctl user usage alice)"
[[ $usage == *alice*50G*"monthly, day 1"*active* ]] || fail "rayctl user usage: $usage"
[[ $(x systemctl cat niko-naive.service) == *" -stats-socket /run/niko/naive/stats.sock"* ]] || fail "naive has no stats socket"
for i in $(seq 60); do
	status="$(x rayctl status)"
	if grep -Eq '^traffic inner +ok ' <<<"$status" && grep -Eq '^traffic hy2o +ok ' <<<"$status"; then
		break
	fi
	[[ $i == 60 ]] && fail "rayd does not read the counters: $status"
	sleep 1
done
x grep -q StatsService /var/lib/raycontrol/rendered/inner/xray.json || fail "inner's Xray does not count"
x rayctl user limit alice off >/dev/null 2>&1 || fail "rayctl user limit off"
[[ $(x rayctl user usage) == *"no user has a traffic limit"* ]] || fail "a limit left after off"
# By default rcinv3: by the node's name (-domain), with SPA v3 (the host is
# an address); the name resolves nowhere here, and rayctl goes to the
# node's address with the name as SNI (names-v1 §6).
invited="$(x rayctl device invite alice console -role admin)" || fail "rayctl device invite"
invite="$(grep -o 'RCINV3:[A-Z2-7]*' <<<"$invited")" || fail "no rcinv3 invite"
# An admin's invite has a PIN unless -pin=false (api-v1 §3).
invite_pin="$(grep -oE '^PIN [0-9]{3} [0-9]{3}' <<<"$invited" | tr -dc '0-9' || true)"
[[ ${#invite_pin} == 6 ]] || fail "no PIN on the admin's invite"
# From the client's container: register a device from the invite, then
# administer the node through the API with it, and give it a new key.
# shellcheck disable=SC2016 # expands in the client container
client_run "$net" "$image" "$bin" sh -ec '
	/opt/rc/rayctl remote enroll -o /root/console.rcdev -pin "$2" "$1"
	/opt/rc/rayctl -remote /root/console.rcdev status
	/opt/rc/rayctl -remote /root/console.rcdev user add carol
	/opt/rc/rayctl -remote /root/console.rcdev remote rotate
	/opt/rc/rayctl -remote /root/console.rcdev remote whoami
	/opt/rc/rayctl -remote /root/console.rcdev ports | grep -Eq "^tcp\+udp +[0-9]+-[0-9]+ +spa +random +everyone "
	if /opt/rc/rayctl -remote /root/console.rcdev backup; then exit 1; fi
	if /opt/rc/rayctl remote enroll -o /root/again.rcdev -pin "$2" "$1"; then echo "an invite worked twice"; exit 1; fi
' _ "$invite" "$invite_pin" | sed -E 's/rc(dev|inv)1:[A-Za-z0-9_-]+/rc\11:<redacted>/g; s/(RCINV[23]):[A-Z2-7]+/\1:<redacted>/g' || fail "remote API from the client"
[[ $(x rayctl user list) == *carol* ]] || fail "the user made through the remote API is missing"
[[ $(x rayctl audit) == *"alice/console (remote)"* ]] || fail "the remote admin is not in the audit log"
[[ $(x rayctl device list alice) == *registered* ]] || fail "the remote device is not listed as registered"
# rayctl ports: installed without -ports, every number the node's own.
ports="$(x rayctl ports)" || fail "rayctl ports"
if ! grep -Eq '^tcp\+udp +[0-9]+ +sub +random +after the knock' <<<"$ports" || ! grep -Eq '^tcp +443 +reality +fixed ' <<<"$ports" ||
	! grep -Eq '^udp +[0-9]+-[0-9]+ +hy2o rotation +random ' <<<"$ports" || grep -q chosen <<<"$ports"; then
	fail "rayctl ports: $ports"
fi

# The egress policy (spec/egress-policy-v1.md): this system's nft takes the
# rules (the kernel is the runner's), rayspa puts them in force, and they
# come back with the table after the reloads below.
egress_in_force() {
	for _ in $(seq 20); do
		if x rayctl egress | grep -Eq '^in force +yes'; then
			return 0
		fi
		sleep 0.5
	done
	fail "the egress policy is not in force after $1: $(x rayctl egress 2>&1)"
}
log "$distro: the egress policy"
x rayctl egress block bittorrent || fail "rayctl egress block bittorrent"
x rayctl egress block smtp >/dev/null || fail "rayctl egress block smtp"
egress_in_force "rayctl egress block"
[[ $(x nft list chain inet raycontrol egress) == *'comment "bittorrent-tcp"'* ]] || fail "no BitTorrent rule in the egress chain"
[[ $(x rayctl status) == *"egress"*"blocked: bittorrent, smtp"* ]] || fail "rayctl status does not show the egress policy"

# The connection limits (spec/conn-limit-v1.md §8): on by default; off takes
# the per-address limit out of the table within seconds, and naive's
# limits with the file it rereads; the DNS tunnels' port skips conntrack;
# the guard reports to rayd; status and metrics show it all.
in_rate() {
	local got
	for _ in $(seq 20); do
		got=false
		if [[ $(x nft list chain inet raycontrol in_rate) == *'comment "in-rate"'* ]]; then got=true; fi
		if [[ $got == "$1" ]]; then return 0; fi
		sleep 0.5
	done
	fail "the per-address limit is not $2: $(x nft list chain inet raycontrol in_rate 2>&1)"
}
log "$distro: the connection limits"
[[ $(x rayctl conn-limit) == *"limits"*"on (rayctl conn-limit off)"* ]] || fail "rayctl conn-limit: $(x rayctl conn-limit)"
in_rate true "on by default"
[[ $(x nft list set inet raycontrol dns_ports) == *"53"* ]] || fail "the DNS tunnels' port is not past conntrack"
x rayctl conn-limit off >/dev/null || fail "rayctl conn-limit off"
in_rate false "off"
[[ $(x rayctl conn-limit) == *"off (rayctl conn-limit on)"* ]] || fail "rayctl conn-limit after off: $(x rayctl conn-limit)"
[[ $(x rayctl audit -n 1) == *conn_limit.set* ]] || fail "rayctl conn-limit off is not audited"
x rayctl conn-limit on >/dev/null || fail "rayctl conn-limit on"
in_rate true "on again"
# rayspa reports the guard once a minute, rayd reads the table every 15 s.
for _ in $(seq 70); do
	[[ $(x rayctl conn-limit) == *"guard"*"off;"* ]] && break
	sleep 1
done
[[ $(x rayctl conn-limit) == *"guard"*"off;"* ]] || fail "no guard report: $(x rayctl conn-limit)"
[[ $(x rayctl status) == *"conn-limit"*"on; nobody at a limit in 15 min"* ]] || fail "rayctl status: $(x rayctl status)"
metrics="$(x /usr/local/bin/rayctl metrics)" || fail "rayctl metrics"
for m in raycontrol_conntrack_max raycontrol_conn_guard_on 'raycontrol_conn_inbound_dropped_packets_total{proto="tcp"}'; do
	[[ $metrics == *"$m"* ]] || fail "metrics lack $m"
done

log "$distro: memory (docs/spec/memory-v1.md §4)"
# The data plane in its slice, rayd and rayspa outside it, the OOM scores of
# their kinds, a limit as systemd sees it; whether the kernel holds the units
# to it depends on the container's cgroup: rayctl check says so.
[[ $(x systemctl show -p Slice --value niko-front.service) == raycontrol-data.slice ]] || fail "the front is not in the data slice"
[[ $(x systemctl show -p Slice --value rayd.service) == system.slice ]] || fail "rayd is not in system.slice"
[[ $(x systemctl show -p OOMScoreAdjust --value rayspa.service) == -900 ]] || fail "rayspa's OOM score: $(x systemctl show -p OOMScoreAdjust --value rayspa.service)"
[[ $(x systemctl show -p OOMScoreAdjust --value niko-front.service) == -500 ]] || fail "the front's OOM score"
front_max="$(x systemctl show -p MemoryMax --value niko-front.service)"
[[ $front_max =~ ^[0-9]+$ ]] || fail "the front has no memory limit: $front_max"
check="$(x rayctl check 2>&1 || true)"
[[ $check == *"memory budget"* && $check == *"memory limits"* ]] || fail "rayctl check has no memory results: $check"
grep -E 'memory (budget|limits)|data plane memory' <<<"$check" >&2 || true
limited=() # the units with a memory limit, for memory_held
if [[ -n ${TEST_MEMORY:-} ]]; then
	# Under the container's limit the host's memory is that limit, as
	# systemd takes it (physical_memory()): the less of MemTotal (the
	# runner's) and the memory.max of PID 1's cgroup, each in whole pages.
	page="$(x getconf PAGESIZE)"
	cg_max="$(x cat /sys/fs/cgroup/memory.max)"
	# shellcheck disable=SC2016 # awk's own
	mem_kb="$(x awk '$1 == "MemTotal:" {print $2}' /proc/meminfo)"
	[[ $page =~ ^[0-9]+$ && $cg_max =~ ^[0-9]+$ && $mem_kb =~ ^[0-9]+$ ]] ||
		fail "the node container's memory: page $page, memory.max $cg_max, MemTotal $mem_kb kB"
	host_mem=$((cg_max / page * page))
	if ((mem_kb * 1024 / page * page < host_mem)); then
		fail "the container's limit $cg_max is not below the runner's memory ($mem_kb kB)"
	fi
	[[ $check == *"of a $((host_mem >> 20)) MiB container limit"* ]] ||
		fail "rayctl check's budget is not of the container's limit ($((host_mem >> 20)) MiB): $check"
	grep -qE '^ +ok +memory limits: the kernel holds' <<<"$check" || fail "the kernel does not hold the units to their limits: $check"
	# Each limit as systemd computes the share: floor(pages × share / 10000)
	# pages.
	pages=$((host_mem / page))
	files="$(x sh -c 'grep -l "^MemoryMax=" /etc/systemd/system/*.service /etc/systemd/system/raycontrol-data.slice')"
	for f in $files; do
		u="${f##*/}"
		share="$(x sed -n 's/^MemoryMax=\([0-9]*\)\.\([0-9][0-9]\)%$/\1\2/p' "$f")"
		[[ $share =~ ^[0-9]+$ ]] || fail "$u: MemoryMax is not a share: $(x grep '^MemoryMax=' "$f")"
		# shellcheck disable=SC2017 # whole pages, as systemd
		want=$((pages * 10#$share / 10000 * page))
		got="$(x systemctl show -p MemoryMax --value "$u")"
		[[ $got == "$want" ]] || fail "$u: MemoryMax $got bytes, want $want ($share/10000 of $pages pages of $page)"
		if [[ $u == *.service ]]; then
			limited+=("$u")
		fi
	done
	[[ $files == *raycontrol-data.slice* && ${#limited[@]} -ge 3 ]] || fail "too few units with a memory limit: $files"
	log "$distro: ${#limited[@]} units and the data slice by the container's $((host_mem >> 20)) MiB"
fi

# The data plane's swap (memory-v1 §4): off is MemorySwapMax=0 on the data
# slice alone, at once and without a restart; on is the default again, with
# no file. The kernel's memory.swap.max only where the container has its
# memory controller (TEST_MEMORY).
log "$distro: the data plane's swap"
main_pids() {
	local u
	for u in rayd.service "${dataplane[@]}"; do
		printf '%s=%s ' "$u" "$(x systemctl show -p MainPID --value "$u")"
	done
}
swap_kernel() {
	[[ -n ${TEST_MEMORY:-} ]] || return 0
	local cg got
	cg="$(x systemctl show -p ControlGroup --value raycontrol-data.slice)"
	got="$(x cat "/sys/fs/cgroup$cg/memory.swap.max")" || fail "no memory.swap.max of the data slice ($cg)"
	[[ $got == "$1" ]] || fail "the data slice's memory.swap.max is $got, want $1"
}
pids="$(main_pids)"
[[ $pids != *"=0 "* ]] || fail "a unit without its process: $pids"
[[ $(x systemctl show -p MemorySwapMax --value raycontrol-data.slice) == infinity ]] || fail "the data slice's swap is not on by default"
swap_kernel max
out="$(x rayctl memory swap off 2>&1)" || fail "rayctl memory swap off: $out"
# Who put the slice's values on its cgroup, systemd after the reload or
# rayctl after 2 s: apply's "data slice:" lines.
printf '%s\n' "$out" >&2
[[ $out == *"nothing is reclaimed at this moment"* ]] || fail "rayctl memory swap off said: $out"
[[ $(x systemctl show -p MemorySwapMax --value raycontrol-data.slice) == 0 ]] ||
	fail "the data slice's MemorySwapMax: $(x systemctl show -p MemorySwapMax --value raycontrol-data.slice)"
[[ $(x systemctl show -p MemorySwapMax --value rayd.service) == infinity ]] || fail "rayd lost its swap"
[[ $(x cat /etc/raycontrol/memory.json) == '{"data_swap": false}' ]] || fail "the setting: $(x cat /etc/raycontrol/memory.json)"
out="$(x rayctl memory)"
[[ $out == *"off: the data plane does not swap"* && $out != *WARNING* ]] || fail "rayctl memory: $out"
[[ $(x rayctl status) == *"data plane swap off"* ]] || fail "rayctl status has no swap off: $(x rayctl status)"
swap_kernel 0
if [[ -n ${TEST_MEMORY:-} ]]; then
	grep -qE '^ +ok +data plane swap: off' <<<"$(x rayctl check 2>&1 || true)" || fail "rayctl check on the swap: $(x rayctl check 2>&1)"
fi
[[ $(main_pids) == "$pids" ]] || fail "a unit restarted for swap off: before $pids, after $(main_pids)"
out="$(x rayctl memory swap on 2>&1)" || fail "rayctl memory swap on: $out"
printf '%s\n' "$out" >&2
[[ $(x systemctl show -p MemorySwapMax --value raycontrol-data.slice) == infinity ]] || fail "the data slice's swap is not on again"
x test ! -e /etc/raycontrol/memory.json || fail "swap on left the setting's file"
[[ $(x rayctl status) != *"data plane swap"* ]] || fail "rayctl status on the default swap: $(x rayctl status)"
swap_kernel max
[[ $(main_pids) == "$pids" ]] || fail "a unit restarted for swap on: before $pids, after $(main_pids)"

# A new host size under the running slice (arngory/raycontrol#105): the
# container's limit lowered for real (docker update), rayctl apply, and the
# slice's MemoryMax and MemoryHigh are systemd's shares of the new size in
# whole pages, in systemd and in the kernel; then back to TEST_MEMORY.
# Units restart only for a file that changed; nothing is faked.
# rayd's share is the same at both sizes (22.49 %), its bytes are not: its
# file does not change, apply does not restart it and holds its cgroup as
# the slice's; a data unit's share changes, and its restart applies it.
slice_sized() {
	local size=$1 cg_max page pages out cg p prop file share want got kernel rayd_pid u
	rayd_pid="$(x systemctl show -p MainPID --value rayd.service)"
	docker update --memory "$size" --memory-swap "$size" "$node" >/dev/null || fail "docker update --memory $size"
	out="$(x rayctl apply 2>&1)" || fail "rayctl apply at $size: $out"
	grep -E '^(warning: )?[a-z0-9.-]+( slice)?: memory\.' <<<"$out" >&2 || true
	wait_active rayd.service rayspa.service "${dataplane[@]}"
	[[ $(x systemctl show -p MainPID --value rayd.service) == "$rayd_pid" ]] || fail "rayd restarted at $size: its file did not change"
	for u in rayd.service niko-dns.service; do
		cg="$(x systemctl show -p ControlGroup --value "$u")"
		got="$(x systemctl show -p MemoryMax --value "$u")"
		kernel="$(x cat "/sys/fs/cgroup$cg/memory.max")"
		[[ $got =~ ^[0-9]+$ && $kernel == "$got" ]] || fail "$u at $size: MemoryMax $got in systemd, memory.max $kernel in the kernel"
	done
	page="$(x getconf PAGESIZE)"
	cg_max="$(x cat /sys/fs/cgroup/memory.max)"
	[[ $cg_max =~ ^[0-9]+$ ]] || fail "the container's memory.max at $size: $cg_max"
	pages=$((cg_max / page))
	cg="$(x systemctl show -p ControlGroup --value raycontrol-data.slice)"
	for p in MemoryMax:memory.max MemoryHigh:memory.high; do
		prop=${p%:*} file=${p#*:}
		share="$(x sed -n "s/^$prop=\([0-9]*\)\.\([0-9][0-9]\)%\$/\1\2/p" /etc/systemd/system/raycontrol-data.slice)"
		[[ $share =~ ^[0-9]+$ ]] || fail "the slice's $prop at $size is not a share"
		# shellcheck disable=SC2017 # whole pages, as systemd
		want=$((pages * 10#$share / 10000 * page))
		got="$(x systemctl show -p "$prop" --value raycontrol-data.slice)"
		kernel="$(x cat "/sys/fs/cgroup$cg/$file")"
		[[ $got == "$want" && $kernel == "$want" ]] ||
			fail "the slice's $prop at $size: systemd $got, kernel $kernel, want $want ($share/10000 of $pages pages)"
	done
	log "$distro: the data slice held at $size: $(x systemctl show -p MemoryMax --value raycontrol-data.slice) bytes"
}
if [[ -n ${TEST_MEMORY:-} ]]; then
	log "$distro: the host's size changes under the running slice"
	slice_sized 896m
	slice_sized "$TEST_MEMORY"
fi

# memory_held: under TEST_MEMORY, oom_kill 0 in the container's
# memory.events proves nothing in it was killed for memory since its boot;
# and (unless $2 is "kills") no unit with a limit was restarted by systemd
# since its last start (a manual start or restart sets NRestarts to 0).
# $1 says when.
memory_held() {
	[[ -n ${TEST_MEMORY:-} ]] || return 0
	local events kills u n
	events="$(x cat /sys/fs/cgroup/memory.events)" || fail "no memory.events of the node container ($1)"
	kills="$(awk '$1 == "oom_kill" {print $2}' <<<"$events")"
	[[ $kills == 0 ]] || fail "$kills processes of the node container killed for memory ($1): $events"
	if [[ ${2:-} == kills ]]; then
		return 0
	fi
	for u in "${limited[@]}"; do
		n="$(x systemctl show -p NRestarts --value "$u")"
		[[ $n == 0 ]] || fail "$u restarted $n times ($1): $(x journalctl --no-pager -u "$u" -n 10 -o cat)"
	done
}

log "$distro: host firewall reloads and flush ruleset"
case $distro in
debian*) x systemctl restart nftables.service && wait_table "nftables restart" ;;
ubuntu*) x ufw reload && wait_table "ufw reload" ;;
rocky*) x firewall-cmd --reload && wait_table "firewalld reload" ;;
esac
client "$laptop" >/dev/null || fail "probe after the firewall reload"
x nft flush ruleset
wait_table "nft flush ruleset"
client "$laptop" >/dev/null || fail "probe after flush ruleset"
egress_in_force "nft flush ruleset"
# Output is captured before matching: under pipefail, `x … | grep -q` fails
# when grep exits early and docker exec dies of SIGPIPE (141).
# Warnings reach journald at warning priority: journalctl -p warning, as the
# guide says, shows rayspa's note about the restored table.
# (Where journald itself runs: some container hosts cannot start it.)
if x systemctl is-active --quiet systemd-journald; then
	[[ $(x journalctl -u rayspa -p warning --no-pager) == *"table was removed"* ]] || fail "rayspa's warning is not at warning priority"
fi

# rayspa starting while rayd is down takes its saved snapshot: the admin
# addresses reach SSH without rayd (Q-3).
log "$distro: rayspa without rayd"
x systemctl stop rayd.service
x systemctl restart rayspa.service
wait_table "rayspa restart without rayd"
x test -s /var/lib/rayspa/snapshot.pb || fail "rayspa saved no snapshot"
# The table comes up empty first; the saved snapshot follows right after.
restored=0
for _ in $(seq 20); do
	if [[ $(x nft list set inet raycontrol admin4) == *192.0.2.1* ]]; then
		restored=1
		break
	fi
	sleep 0.5
done
[[ $restored == 1 ]] || fail "rayspa without rayd lost the admin addresses"
x systemctl start rayd.service
wait_active rayd.service rayspa.service "${dataplane[@]}"

# The reboot starts the container's cgroup and the units' counts anew.
memory_held "before the reboot"
log "$distro: reboot"
node_restart "$node"
boot
# The container comes back in a new network namespace with the kernel's
# own conntrack times; a host's systemd-sysctl applies /etc/sysctl.d at
# boot (the administrator's file, raycontrol's). The Rocky images here
# have no systemd-sysctl.service (a Rocky host has): do its work, or the
# administrator's TIME_WAIT is lost at this reboot, and the next apply,
# seeing the kernel's 120, lowers it to 60 and journals 120 for uninstall
# to put back, which is right on a host and wrong for this comparison.
# Like systemd-sysctl, it goes on past a key the container may not set
# (net.core.*: "Operation not permitted").
x sh -c 'systemctl cat systemd-sysctl.service >/dev/null 2>&1 || sysctl -e -q --system >/dev/null || true'
wait_active rayd.service rayspa.service "${dataplane[@]}"
ip="$(node_ip "$node")"
client -addr "$ip" "$laptop" >/dev/null || fail "probe after reboot"
# From its file at boot.
if x systemctl cat systemd-sysctl.service >/dev/null 2>&1; then
	reserved "after the reboot (systemd-sysctl, its file)"
fi
conntrack_times "after the reboot (modules-load.d, then systemd-sysctl)"

log "$distro: report"
x /usr/local/bin/rayctl report -logs info -o /root/report.txt > /dev/null || fail "rayctl report"
report="$(x cat /root/report.txt)"
for section in "== versions" "== system" "== node" "== units" "checks"; do
	[[ $report == *"$section"* ]] || fail "report lacks $section"
done
for leak in "$ip" example.test rcdev1: rcinv1: RCINV2: RCINV3: "$phone_id"; do
	if [[ $report == *"$leak"* ]]; then
		fail "report leaks $leak"
	fi
done

# Past here the test breaks units on purpose (a rayd, a niko-server that do
# not start): their restarts count, the kernel's kills still do not.
memory_held "after the reboot"
log "$distro: update and rollback"
# The same binaries as a release would bring them (test mode, no
# signature): replaced, restarted, applied, checked; then put back.
x /usr/local/bin/rayctl update -local /opt/rc -yes || fail "rayctl update"
x test -s /var/lib/raycontrol-install/previous/rayd || fail "update kept no previous binaries"
# And the database as it was with rayd stopped, for a rollback across a
# schema change (Q-2).
[[ $(x stat -c %a /var/lib/raycontrol-install/previous/rayd.db) == 600 ]] || fail "update kept no copy of the database"
wait_active rayd.service rayspa.service "${dataplane[@]}"
# Channel probes still work after the restart (UDP echo included).
out="$(client -channel -addr "$ip" "$laptop")" || fail "probe after update: $out"
[[ $out == *"channel udp: 50 sent, 50 back"* ]] || fail "no UDP echo after update: $out"
x /usr/local/bin/rayctl update -rollback || fail "rayctl update -rollback"
wait_active rayd.service rayspa.service "${dataplane[@]}"
client -addr "$ip" "$laptop" >/dev/null || fail "probe after rollback"
# A release whose rayd does not start: the update puts the previous
# binaries back by itself.
x sh -c 'mkdir -p /root/broken && cp /opt/rc/* /root/broken/ && printf "#!/bin/sh\nexit 1\n" > /root/broken/rayd && chmod 755 /root/broken/rayd'
if x /usr/local/bin/rayctl update -local /root/broken -yes; then
	fail "an update with a broken rayd succeeded"
fi
wait_active rayd.service rayspa.service "${dataplane[@]}"
client -addr "$ip" "$laptop" >/dev/null || fail "probe after the automatic rollback"
x rm -rf /root/broken
# A release whose niko-server does not start: rayd and rayspa come back,
# the data plane does not; the update rolls back by itself all the same.
x sh -c 'mkdir -p /root/broken && cp /opt/rc/* /root/broken/ && printf "#!/bin/sh\nexit 1\n" > /root/broken/niko-server && chmod 755 /root/broken/niko-server'
if x /usr/local/bin/rayctl update -local /root/broken -yes; then
	fail "an update with a broken niko-server succeeded"
fi
wait_active rayd.service rayspa.service "${dataplane[@]}"
client -addr "$ip" "$laptop" >/dev/null || fail "probe after the automatic rollback (niko-server)"
x rm -rf /root/broken

log "$distro: backup, restore and metrics"
x sh -c 'umask 077 && echo "a test passphrase" > /root/pass'
x /usr/local/bin/rayctl backup -o /root/node.rcbak -passphrase-file /root/pass || fail "rayctl backup"
[[ $(x stat -c %a /root/node.rcbak) == 600 ]] || fail "the backup is not 0600"
if x grep -qa -e SQLite -e alice /root/node.rcbak; then
	fail "the backup is readable without the passphrase"
fi
x rayctl user add bob >/dev/null
x /usr/local/bin/rayctl restore -i /root/node.rcbak -passphrase-file /root/pass -yes || fail "rayctl restore"
users="$(x rayctl user list)"
[[ $users == *alice* && $users != *bob* ]] || fail "restore did not bring back the state of the backup: $users"
wait_active rayd.service rayspa.service "${dataplane[@]}"
client -addr "$ip" "$laptop" >/dev/null || fail "probe after restore"
# Three users: alice, carol from the remote API, the operator's own.
metrics="$(x /usr/local/bin/rayctl metrics)" || fail "rayctl metrics"
for m in 'raycontrol_users{state="active"} 3' 'raycontrol_services{kind="dnstt",enabled="true"} 1' \
	'raycontrol_early_drops_packets_total{reason="ipv4-fragment"}'; do
	[[ $metrics == *"$m"* ]] || fail "metrics lack $m: $metrics"
done
x rm -f /root/node.rcbak /root/pass

memory_held "at the end" kills
log "$distro: uninstall"
x /usr/local/bin/rayctl uninstall -yes || fail "rayctl uninstall"
snapshot /root/after.snap
# Compared here: minimal images (Rocky 9) have no diff.
if ! diff -u <(x cat /root/before.snap) <(x cat /root/after.snap) >&2; then
	fail "the host after uninstall differs from before the install (diff above)"
fi
for p in /usr/local/bin/rayd /usr/local/bin/rayctl /usr/local/libexec/raycontrol /var/lib/raycontrol /var/lib/raycontrol-install /etc/systemd/system/rayd.service; do
	if x test -e "$p"; then
		fail "$p is still there after uninstall"
	fi
done

log "$distro: PASS"

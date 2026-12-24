#!/usr/bin/env bash
# The memory budgets of docs/spec/memory-v1.md §5 under real pressure, on a
# throwaway node of the VM bench (test/vm/README.md): naive's tunnels whose
# upload nobody reads, over HTTP/2 and HTTP/3, up to the budget and past
# it; DoH's connections without a token and with one; the kernel's socket
# memory in the units' cgroups (cgroup v2). §7's naive pressure scenario,
# on the local bench (not in CI): it fails when rayd, rayspa or the front
# restarted or was OOM-killed since the install (naive's are only said).
#
#   test/vm/pressure.sh [-memory MIB] [-out DIR] [SCENARIO...]
#
# SCENARIOs (default: all, in this order): naive-h2 naive-h3
# naive-h3-burst naive-h3-after naive-evict doh; by name only: naive-dl-h2,
# naive-dl-h3 (also naive-dl-h2-TAG, naive-dl-h3-TAG) and naive-lowat
# (speed-v1 §2.4). The node is rc-t-pressure-N (test/vm/transport.sh), MIB of memory
# (1024 by default), installed from this checkout as test/install/run.sh
# installs one, the site's certificate from a throwaway CA, naive and DoH
# for users u1..u12. All load comes from this host over the bench bridge
# (test/vm/pressure: every socket bound to rcbr0, every peer in
# 203.0.113.0/24); the tunnels' destination is a sink on 203.0.113.1. The
# load processes run under ulimits (open files, address space). Each
# scenario writes the node's readings before and after into DIR
# (snapshots: TrafficSnapshot.Memory as rayctl metrics gives it, rayctl
# conn-limit, memory.current/max/high/peak/events and memory.stat's sock
# of rayd, rayspa, the front, naive and the data slice, NRestarts) and
# the load's JSON summaries; summary.txt has one line a reading.
#
# The node's links (passwords, DoH tokens), the CA key and the install
# log stay in DIR, 0600 (umask 077); none is printed. The EXIT trap stops
# the load and removes the node (domain, volumes, lease).
#
# PRESSURE_SERVE=1 (development): after the set-up, run each scenario
# named in DIR/run.req as it comes, until DIR/stop exists.
set -euo pipefail
umask 077
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
export TEST_TRANSPORT=vm
# shellcheck source=test/install/lib.sh
. "$repo/test/install/lib.sh"

mem=1024
out=""
while (($#)); do
	case $1 in
	-memory) mem=${2:?}; shift 2 ;;
	-out) out=${2:?}; shift 2 ;;
	-*) die "pressure: no option $1" ;;
	*) break ;;
	esac
done
scenarios=("$@")
((${#scenarios[@]})) || scenarios=(naive-h2 naive-h3 naive-h3-burst naive-h3-after naive-evict doh)
if ! [[ $mem =~ ^[0-9]+$ ]] || ((mem < 512 || mem > 2048)); then die "pressure: -memory 512 to 2048 MiB"; fi
VM_MEMORY_MIB=$mem
VM_TAG=pressure
STATE=${RC_BENCH_STATE:-$HOME/.local/state/rc-bench}
CACHE=${RC_BENCH_CACHE:-$HOME/.cache/rc-bench}
out=${out:-$STATE/pressure/$(date +%Y%m%d-%H%M%S)-${mem}m}
mkdir -p "$out"
out="$(cd "$out" && pwd)"
node=pressure
USERS=12

# The load's limits: open files and address space of each load process,
# its Go heap's soft limit.
LOAD_NOFILE=8192
LOAD_VMEM_KB=$((8 << 20))
export GOMEMLIMIT=1GiB

log "pressure: out $out, node of $mem MiB"

# --- the binaries: rayd, rayspa, rayctl of this checkout; xray and
# niko-server as test/vm/bench.sh node has them (its cache, checked
# against deploy/versions.env where pinned).
bin=$out/bin
mkdir -p "$bin"
log "building rayd, rayspa, rayctl and the load from $repo ($(git -C "$repo" describe --always --dirty))"
for c in rayd rayspa rayctl; do
	(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$bin/$c" "./cmd/$c")
done
(cd "$repo" && CGO_ENABLED=0 go build -trimpath -o "$out/pressure" ./test/vm/pressure)
# shellcheck source=deploy/versions.env
. "$repo/deploy/versions.env"
f=$CACHE/dataplane/xray-$XRAY_COMMIT
[[ -x $f ]] || die "pressure: no xray $XRAY_COMMIT in $CACHE/dataplane (test/vm/bench.sh node builds it)"
install -m 0755 "$f" "$bin/xray"
f=$CACHE/dataplane/niko-server-$NIKO_SERVER_TAG
echo "$NIKO_SERVER_SHA256_AMD64  $f" | sha256sum -c --quiet - || die "pressure: niko-server in $CACHE does not match deploy/versions.env"
install -m 0755 "$f" "$bin/niko-server"

# --- the host's load processes, stopped by the trap: pids are those not
# waited for yet (reap takes one out), so the trap signals no PID of ours
# that the system may have given to another process since.
pids=()
reap() {
	local p=$1 q keep=()
	wait "$p" || true
	for q in "${pids[@]}"; do [[ $q == "$p" ]] || keep+=("$q"); done
	pids=("${keep[@]}")
}
cleanup() {
	local p
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	for p in "${pids[@]}"; do wait "$p" 2>/dev/null || true; done
	node_down "$node"
	log "pressure: node removed; results in $out"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# load ARGS...: the load tool under its limits.
load() (
	ulimit -n "$LOAD_NOFILE"
	ulimit -v "$LOAD_VMEM_KB"
	exec "$out/pressure" "$@"
)

# load_bg OUT ERR ARGS...: the same in the background, $! its own PID (one
# fork: a function's subshell would leave the tool behind when the trap
# kills it), stopped by the trap.
load_bg() {
	local o=$1 e=$2
	shift 2
	(
		ulimit -n "$LOAD_NOFILE"
		ulimit -v "$LOAD_VMEM_KB"
		exec "$out/pressure" "$@"
	) >"$o" 2>"$e" &
	pids+=($!)
}

x() { node_x "$node" "$@"; }

node_up "$node" none raycontrol-test:debian13 -v "$bin:/opt/rc:ro" -v "$repo/install:/opt/install:ro"
ip="$(node_ip "$node")"
# The sinks' ports on the host, by the node's lease (.100-.199): two runs
# side by side do not meet.
SINK_PORT=$((18000 + 2 * (${ip##*.} - 100)))
SINK_DOWN_PORT=$((SINK_PORT + 1))
# A sink that writes as fast as it can (the kernel's buffers): downloads.
SINK_FAST_PORT=$((19000 + ${ip##*.} - 100))
# shellcheck disable=SC2016 # expands on the node
x sh -c '. /etc/os-release; echo "$PRETTY_NAME, kernel $(uname -r), $(systemctl --version | head -1), MemTotal $(awk "/MemTotal/ {print \$2}" /proc/meminfo) kB"' | tee "$out/node.txt"
x timeout 120 systemctl is-system-running --wait >/dev/null || true

log "pressure: bootstrap -host $ip -services reality (log in $out/install.log)"
x env RAYCONTROL_LOCAL_DIR=/opt/rc bash /opt/install/bootstrap.sh -host "$ip" -domain example.test -admin 192.0.2.1 -services reality \
	>"$out/install.log" 2>&1 || die "pressure: bootstrap failed (see $out/install.log)"
# The site's certificate from a throwaway CA, as bench.sh gives rc-node's.
x sh -ec 'cd /root && umask 077
	openssl req -x509 -newkey rsa:4096 -nodes -days 2 -subj /CN=test-root -keyout ca.key -out ca.pem
	openssl req -newkey rsa:4096 -nodes -subj /CN=test-inter -keyout int.key -out int.csr
	printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > int.ext
	openssl x509 -req -in int.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile int.ext -out int.pem
	openssl req -newkey rsa:2048 -nodes -subj /CN=example.test -keyout site.key -out site.csr
	printf "subjectAltName=DNS:example.test,DNS:*.example.test\nextendedKeyUsage=serverAuth\n" > site.ext
	openssl x509 -req -in site.csr -CA int.pem -CAkey int.key -CAcreateserial -days 2 -extfile site.ext -out site.crt
	cat site.crt int.pem ca.pem > site.pem
	rayctl service cert site -chain /root/site.pem -key /root/site.key
	rm -f ca.key int.key int.csr site.csr ca.srl int.srl' >"$out/cert.log" 2>&1 || die "pressure: the site's certificate (see $out/cert.log)"
x cat /root/ca.pem >"$out/ca.pem"
x rayctl service add naive naive >>"$out/install.log" 2>&1 || die "pressure: service add naive"
x rayctl service add doh doh >>"$out/install.log" 2>&1 || die "pressure: service add doh"
for i in $(seq "$USERS"); do
	x rayctl user add "u$i" -services naive,doh >>"$out/install.log" 2>&1 || die "pressure: user add u$i"
done
x rayctl apply >>"$out/install.log" 2>&1 || die "pressure: rayctl apply (see $out/install.log)"
for u in rayd.service rayspa.service niko-front.service niko-naive.service; do
	for _ in $(seq 60); do
		x systemctl is-active --quiet "$u" && continue 2
		sleep 1
	done
	die "pressure: $u is not active"
done
# Each user's naive link, a file each (0600). A DoH token is a device's
# (R4-37): u1 and u2 get a device each, and their DoH links come from the
# subscription as the device fetches it (rayctl probe -links, from this
# host, HOME in DIR).
mkdir -p "$out/links" "$out/home"
for i in $(seq "$USERS"); do
	x rayctl user export "u$i" >"$out/links/u$i.all"
	grep -m1 '^naive+https://' "$out/links/u$i.all" >"$out/links/u$i.naive" || die "pressure: no naive link for u$i"
done
for i in 1 2; do
	x rayctl device add "u$i" "d$i" | grep -m1 '^rcdev1:' >"$out/links/u$i.rcdev" || die "pressure: no device bundle for u$i"
	HOME=$out/home "$bin/rayctl" probe -links "@$out/links/u$i.rcdev" >"$out/links/u$i.probe" 2>&1 || true
	grep -o -m1 'https://[^ ]*/dns-query/[^ ]*' "$out/links/u$i.probe" >"$out/links/u$i.doh" ||
		die "pressure: no DoH link in the subscription of u$i's device"
done
links() { # links FROM TO: the naive link files of users FROM..TO
	local i s=""
	for ((i = $1; i <= $2; i++)); do s+="${s:+,}$out/links/u$i.naive"; done
	echo "$s"
}

# The node's numbers this budget is about, from its own files: the units'
# limits as systemd has them and naive's budget.
# shellcheck disable=SC2016 # expands on the node
x sh -c 'for u in rayd rayspa niko-front niko-naive raycontrol-data.slice; do
	printf "%s MemoryMax=%s MemoryHigh=%s OOMScoreAdjust=%s\n" "$u" "$(systemctl show -p MemoryMax --value $u)" "$(systemctl show -p MemoryHigh --value $u)" "$(systemctl show -p OOMScoreAdjust --value $u)"
done; sysctl net.ipv4.tcp_mem net.ipv4.tcp_rmem net.ipv4.tcp_wmem; rayctl check 2>&1 | grep -E "memory" || true' | tee "$out/limits.txt"

# snap NAME: the node's readings into DIR/NAME.txt, and a line of them
# into summary.txt.
snap() {
	local name=$1
	node_xi "$node" bash -s >"$out/$name.txt" 2>&1 <<-'EOF' || true
		for u in rayd.service rayspa.service niko-front.service niko-naive.service niko-doh.service raycontrol-data.slice; do
			cg=$(systemctl show -p ControlGroup --value "$u")
			d=/sys/fs/cgroup$cg
			printf '== %s NRestarts=%s MainPID=%s\n' "$u" "$(systemctl show -p NRestarts --value "$u")" "$(systemctl show -p MainPID --value "$u")"
			for f in memory.current memory.peak memory.max memory.high memory.swap.current; do
				printf '%s %s\n' "$f" "$(cat "$d/$f" 2>/dev/null)"
			done
			printf 'memory.events %s\n' "$(tr '\n' ' ' <"$d/memory.events")"
			grep -E '^(anon|file|kernel|kernel_stack|sock|shmem) ' "$d/memory.stat" | sed 's/^/memory.stat /'
		done
		echo '== naive metrics'
		rayctl metrics 2>/dev/null | grep -E '^raycontrol_naive_tunnels_' || true
		echo '== conn-limit'
		rayctl conn-limit 2>&1 || true
		echo '== sockstat'
		cat /proc/net/sockstat
		echo '== tcpext'
		awk '/^TcpExt:/ { if (!h) { for (i = 2; i <= NF; i++) k[i] = $i; h = 1 } else for (i = 2; i <= NF; i++) if (k[i] ~ /^TCPMemoryPressures/) print "TcpExt" k[i], $i }' /proc/net/netstat
		echo '== meminfo'
		grep -E '^(MemTotal|MemFree|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
		echo '== oom (kernel log)'
		journalctl -k --no-pager -o cat 2>/dev/null | grep -iE 'oom|out of memory' | tail -5 || true
		echo '== warnings (naive, rayd)'
		journalctl --no-pager -o cat -u niko-naive -u niko-doh -u rayd --since '-10min' 2>/dev/null | grep -iE 'memory|evict|refus|doh|pressure' | tail -20 || true
	EOF
	awk -v n="$name" '
		/^== / { u = $2; for (i = 3; i <= NF; i++) if ($i ~ /^NRestarts=/) { split($i, a, "="); r[u] = a[2] } }
		$1 == "memory.current" { cur[u] = $2 } $1 == "memory.peak" { pk[u] = $2 }
		$1 == "memory.events" { for (i = 2; i <= NF; i += 2) if ($i == "oom_kill") ok[u] = $(i + 1); else if ($i == "high") hi[u] = $(i + 1) }
		$1 == "memory.stat" && $2 == "sock" { sk[u] = $3 }
		$1 == "TcpExtTCPMemoryPressures" { nv = nv " TCPMemoryPressures=" $2 }
		/^raycontrol_naive_tunnels_/ { split($1, m, "{"); sub("raycontrol_naive_tunnels_", "", m[1]); nv = nv " " m[1] "=" $2 }
		END {
			printf "%s:%s\n", n, nv
			for (k in cur) printf "  %-22s current=%dMiB peak=%dMiB sock=%dMiB high_events=%s oom_kill=%s NRestarts=%s\n", k, cur[k] / 1048576, pk[k] / 1048576, sk[k] / 1048576, hi[k], ok[k], r[k]
		}' "$out/$name.txt" | tee -a "$out/summary.txt"
}

# sample NAME SECONDS: snap every 5 s for SECONDS, in the background.
sample() {
	local name=$1 secs=$2 i=0
	while ((i * 5 < secs)); do
		snap "$name-t$((i * 5))" >/dev/null
		i=$((i + 1))
		sleep 5
	done
}

# sink MODE PORT [BUF NAME]: the tunnels' destination on the host.
sink() {
	local name=${4:-$1}
	load_bg "$out/sink-$name.json" "$out/sink-$name.log" sink -listen "203.0.113.1:$2" -mode "$1" -buf "${3:-4096}"
	local p=$!
	sleep 1
	# Ours, listening: not another run's on the same port.
	kill -0 "$p" 2>/dev/null || die "pressure: the $1 sink on 203.0.113.1:$2 did not start: $(cat "$out/sink-$1.log")"
	# From the node's own shell (root, not naive's unit): the host answers.
	x timeout 5 bash -c "exec 3<>/dev/tcp/203.0.113.1/$2" || die "pressure: the node does not reach the sink on 203.0.113.1:$2"
}

restart_naive() {
	# A fresh naive (its counters and charge from zero) for the next
	# scenario; NRestarts counts systemd's own restarts only.
	x systemctl restart niko-naive.service
	sleep 3
}

scenario_naive() { # naive-h2 / naive-h3[-after]: tunnels whose destination reads nothing
	local proto=$1 name=naive-$1 conns streams rate=10 extra=()
	# HTTP/3: one tunnel a connection (an upload fills the connection's window,
	# see after below), the -after variant six.
	if [[ $proto == h2 ]]; then conns=4 streams=6; else conns=4 streams=1; fi
	case ${2:-} in
	burst)
		# HTTP/3 at 10 a second a user: all admitted at F alone, before
		# any upload is blocked (the first mark weighs the charge as it
		# is); the third mark (1.5 B) resets them.
		name=$name-burst
		;;
	"")
		# 2 a second: each upload is charged before the next CONNECT.
		[[ $proto == h3 ]] && rate=2
		;;
	esac
	if [[ ${2:-} == after ]]; then
		# The CONNECTs all answered before any upload: over HTTP/3 an
		# upload fills the connection's window (768 KiB, not grown at the
		# budget) and the next CONNECT's HEADERS wait behind it.
		extra=(-upload-after)
		conns=2 streams=6
		name=$name-after
	fi
	restart_naive
	snap "$name-before"
	sample "$name" 70 &
	local sp=$!
	pids+=("$sp")
	load naive -addr "$ip:443" -ca "$out/ca.pem" -links "$(links 1 10)" -proto "$proto" -conns "$conns" -streams "$streams" \
		-target "203.0.113.1:$SINK_PORT" -mode up -rate "$rate" -hold 45s "${extra[@]}" >"$out/$name.json" 2>"$out/$name.log" || true
	reap "$sp"
	snap "$name-after"
	cat "$out/$name.json"
}

scenario_evict() { # naive-evict: the budget full of unread uploads, then sockets that pile up
	restart_naive
	snap "naive-evict-before"
	sample "naive-evict" 150 &
	local sp=$!
	pids+=("$sp")
	load_bg "$out/naive-evict-up.json" "$out/naive-evict-up.log" naive -addr "$ip:443" -ca "$out/ca.pem" -links "$(links 1 6)" \
		-proto h2 -conns 4 -streams 6 -target "203.0.113.1:$SINK_PORT" -mode up -rate 10 -hold 140s
	local up=$!
	sleep 25
	snap "naive-evict-mid"
	load naive -addr "$ip:443" -ca "$out/ca.pem" -links "$(links 7 12)" -proto h2 -conns 4 -streams 40 -window 16384 -rcvbuf 16384 \
		-target "203.0.113.1:$SINK_DOWN_PORT" -mode down -rate 25 -hold 60s >"$out/naive-evict-down.json" 2>"$out/naive-evict-down.log" || true
	reap "$up"
	reap "$sp"
	snap "naive-evict-after"
	cat "$out/naive-evict-up.json" "$out/naive-evict-down.json"
}

# cpu_usage prints naive's and the front's CPU time (ns) and the node's load.
cpu_usage() {
	# shellcheck disable=SC2016 # the node's shell expands it
	x sh -c 'for u in niko-naive niko-front; do echo "$u $(systemctl show -p CPUUsageNSec --value $u.service)"; done; cat /proc/loadavg' 2>&1 || true
}

scenario_dl() { # naive-dl-h2 / naive-dl-h3: long parallel downloads whose readers read (speed-v1 §2.4)
	local proto=$1 name=naive-dl-$1${2:+-$2}
	restart_naive
	snap "$name-before"
	sample "$name" 70 &
	local sp=$!
	pids+=("$sp")
	cpu_usage >"$out/$name.cpu"
	load naive -addr "$ip:443" -ca "$out/ca.pem" -links "$(links 1 4)" -proto "$proto" -conns 2 -streams 2 \
		-target "203.0.113.1:$SINK_FAST_PORT" -mode read -rate 10 -hold 60s >"$out/$name.json" 2>"$out/$name.log" || true
	cpu_usage >>"$out/$name.cpu"
	reap "$sp"
	snap "$name-after"
	cat "$out/$name.json"
}

scenario_lowat() { # naive-lowat: one h2 connection's downloads with and without a UoT stream on it (TCP_NOTSENT_LOWAT)
	local i st u name p
	restart_naive
	for i in 1 2 3; do
		for st in 1 4; do
			for u in no uot; do
				name=naive-lowat-s$st-$u-$i
				local extra=()
				[[ $u == uot ]] && extra=(-uot)
				load_bg "$out/$name.json" "$out/$name.log" naive -addr "$ip:443" -ca "$out/ca.pem" -links "$(links 11 11)" -proto h2 -conns 1 -streams "$st" \
					-target "203.0.113.1:$SINK_FAST_PORT" -mode read -rate 50 -hold 20s "${extra[@]}"
				p=$!
				sleep 12
				x ss -tniH state established '( sport = :443 )' >"$out/$name.ss" 2>&1 || true
				reap "$p"
				echo "$name: $(cat "$out/$name.json")"
			done
		done
	done
}

scenario_doh() {
	local m
	snap "doh-before"
	for m in "h2idle 30 5" "h3idle 20 5" "h2slow 30 5" "hs 300 100" "hsfull 200 50" "promoted 10 5" "promoted3 6 3"; do
		read -r mode n rate <<<"$m"
		load doh -addr "$ip:443" -ca "$out/ca.pem" -link "$out/links/u1.doh" -mode "$mode" -n "$n" -rate "$rate" -hold 15s \
			>"$out/doh-$mode.json" 2>"$out/doh-$mode.log" || true
		snap "doh-$mode-after" >/dev/null
		echo "doh $mode: $(cat "$out/doh-$mode.json")" | tee -a "$out/summary.txt"
	done
	for f in 0 30 150 300; do
		load doh -addr "$ip:443" -ca "$out/ca.pem" -link "$out/links/u2.doh" -mode initials -flood "$f" -n 10 \
			>"$out/doh-initials-$f.json" 2>"$out/doh-initials-$f.log" || true
		echo "doh initials $f/s: $(cat "$out/doh-initials-$f.json")" | tee -a "$out/summary.txt"
	done
	snap "doh-after"
}

# knock: naive's and DoH's port 443 are open after SPA only (rayctl
# ports: "after the knock"), to this host's address for 30 minutes.
knock() {
	HOME=$out/home "$bin/rayctl" knock -ttl 30m "@$out/links/u1.rcdev" >>"$out/knock.log" 2>&1 || die "pressure: rayctl knock failed (see $out/knock.log)"
}

run_scenario() {
	knock
	case $1 in
	naive-h2) scenario_naive h2 ;;
	naive-h3) scenario_naive h3 ;;
	naive-h3-after) scenario_naive h3 after ;;
	naive-h3-burst) scenario_naive h3 burst ;;
	naive-evict) scenario_evict ;;
	naive-dl-h2) scenario_dl h2 ;;
	naive-dl-h3) scenario_dl h3 ;;
	naive-dl-h2-*) scenario_dl h2 "${1#naive-dl-h2-}" ;;
	naive-dl-h3-*) scenario_dl h3 "${1#naive-dl-h3-}" ;;
	naive-lowat) scenario_lowat ;;
	doh) scenario_doh ;;
	doh-hsfull) # one mode of scenario_doh alone
		load doh -addr "$ip:443" -ca "$out/ca.pem" -link "$out/links/u1.doh" -mode hsfull -n 200 -rate 50 -hold 15s \
			>"$out/doh-hsfull.json" 2>"$out/doh-hsfull.log" || true
		snap doh-hsfull-after
		cat "$out/doh-hsfull.json"
		;;
	*) echo "pressure: no scenario $1" >&2 ;;
	esac
}
# end of scenarios

# verdict: §7's criterion against the install snapshot: no unit but the
# backend restarted by systemd or killed by the kernel's OOM. rayd, rayspa
# and the front must not grow in NRestarts or oom_kill. naive's growth is
# allowed, only said: restart_naive starts each naive scenario afresh,
# which zeroes both counters (a new cgroup, a manual start), so naive's are
# the sums over each scenario's own -after snapshot. Non-zero when any of
# the three grew.
verdict() {
	local u bad=0 a b f r=0 k=0
	for u in rayd.service rayspa.service niko-front.service; do
		read -r -a a <<<"$(counts "$out/install.txt" "$u")"
		read -r -a b <<<"$(counts "$out/final.txt" "$u")"
		((b[0] > a[0] || b[1] > a[1])) || continue
		echo "pressure: FAIL: $u NRestarts ${a[0]} -> ${b[0]}, oom_kill ${a[1]} -> ${b[1]} since the install" | tee -a "$out/summary.txt" >&2
		bad=1
	done
	for f in "$out"/naive-*-after.txt; do
		[[ -e $f ]] || continue
		read -r -a a <<<"$(counts "$f" niko-naive.service)"
		((r += a[0], k += a[1])) || true
	done
	((r == 0 && k == 0)) || echo "pressure: niko-naive.service NRestarts $r, oom_kill $k over its scenarios (the backend: allowed)" | tee -a "$out/summary.txt"
	return "$bad"
}
# counts FILE UNIT: the unit's NRestarts and oom_kill in a snapshot.
counts() {
	awk -v u="$2" '
		/^== / { p = ($2 == u); if (p) for (i = 3; i <= NF; i++) if ($i ~ /^NRestarts=/) { split($i, f, "="); r = f[2] } }
		p && $1 == "memory.events" { for (i = 2; i <= NF; i += 2) if ($i == "oom_kill") k = $(i + 1) }
		END { printf "%d %d\n", r, k }' "$1"
}

sink hold "$SINK_PORT"
sink send "$SINK_DOWN_PORT"
sink send "$SINK_FAST_PORT" 0 fast
snap install
if [[ -n ${PRESSURE_SERVE:-} ]]; then
	log "pressure: serving; scenarios from $out/run.req, $out/stop to end (node $ip; ssh -F $VM_RUN/$node/ssh_config node)"
	echo "$VM_RUN/$node/ssh_config" >"$out/ssh_config.path"
	echo "$ip" >"$out/ip"
	while [[ ! -e $out/stop ]]; do
		if [[ -e $out/run.req ]]; then
			mv "$out/run.req" "$out/run.cur"
			# The scenario functions as the file has them now.
			# shellcheck disable=SC1090
			. <(sed -n '/^scenario_naive() {/,/^# end of scenarios/p' "$here/pressure.sh")
			while read -r s; do
				[[ -n $s ]] && run_scenario "$s" >>"$out/serve.log" 2>&1
			done <"$out/run.cur"
			rm -f "$out/run.cur"
		fi
		sleep 2
	done
	snap final >/dev/null
	verdict
	exit
fi
for s in "${scenarios[@]}"; do
	log "pressure: $s"
	run_scenario "$s"
done
snap final
verdict || die "pressure: a unit other than naive restarted or was killed by the OOM (see $out/summary.txt)"
log "pressure: rayd, rayspa and the front neither restarted nor OOM-killed"

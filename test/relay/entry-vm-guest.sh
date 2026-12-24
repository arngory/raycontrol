#!/usr/bin/env bash
# The part of entry-vm.sh inside the VM, as root.
# shellcheck disable=SC2015 # A && B || fail: B is a check too
set -euo pipefail
exit_ip=198.51.100.130 relay_ip=198.51.100.129 client_ip=198.51.100.2 relay_client=198.51.100.1 port=8443
sh=/root/shared
units=(rayd-relay rayd-relay-entry-sock rayd-relay-entry)
step() { echo "entry vm: $*"; }
fail() {
	echo "FAIL (entry vm): $*" >&2
	rayctl relay entry >&2 || true
	systemctl --no-pager --failed >&2 || true
	journalctl --no-pager -n 60 -u rayspa "${units[@]/#/-u}" >&2 || true
	tail -20 /root/exit.log >&2 || true
	exit 1
}
wait_for() { # SECONDS WHAT COMMAND...
	local limit=$1 what=$2 t0=$SECONDS
	shift 2
	until "$@" >/dev/null 2>&1; do
		((SECONDS - t0 < limit)) || fail "$what (after ${limit}s)"
		sleep 1
	done
}
active() { systemctl is-active --quiet "${units[@]}"; }
steady() { # all three run and none restarted on its own
	active || fail "$1: not all active: $(systemctl is-active "${units[@]}" | tr '\n' ' ')"
	local u n
	for u in "${units[@]}"; do
		n="$(systemctl show -p NRestarts --value "$u")"
		[[ $n == 0 ]] || fail "$1: $u restarted $n times"
	done
}
# Every file of raycontrol's a relay has for its units, by content.
files() {
	local d
	for d in /etc/systemd/system /etc/tmpfiles.d /etc/sysctl.d /etc/raycontrol /var/lib/raycontrol-entry /run/raycontrol-entry \
		/var/lib/rayd-relay-entry-sock /var/lib/rayd-relay/lists; do
		[[ ! -d $d ]] || find "$d" -path '*ray*' -type f -exec sha256sum {} +
	done | sort -k2
}

install -m 0755 /opt/rc/{rayd,rayspa,rayctl} /usr/local/bin/
sysctl -qw net.ipv4.conf.all.rp_filter=0
for n in x c; do ip netns add $n; ip -n $n link set lo up; ip link add "v$n" type veth peer name eth0 netns $n; ip link set "v$n" up; done
ip addr add $relay_ip/25 dev vx
ip addr add $relay_client/25 dev vc
ip -n x addr add $exit_ip/25 dev eth0
ip -n c addr add $client_ip/25 dev eth0
for n in x c; do ip -n $n link set eth0 up; done
ip -n x route add default via $relay_ip
ip -n c route add default via $relay_client
mkdir -m 0700 $sh
ip netns exec x env RAYCONTROL_RELAY_E2E_ROLE=exit RAYCONTROL_RELAY_DIR=$sh RAYCONTROL_RELAY_EXIT=$exit_ip RAYCONTROL_RELAY_SEEN=$relay_ip \
	RAYCONTROL_RELAY_E2E_ENTRY=1 /opt/rc/api.test -test.run TestRelayE2ERole -test.v >/root/exit.log 2>&1 &
wait_for 30 "the exit did not come up" grep -q "exit ready" /root/exit.log

rayctl install -relay $sh/relay.bundle >/root/install.log 2>&1 || { cat /root/install.log; fail "rayctl install -relay"; }
systemctl is-active --quiet rayspa rayd-relay || fail "the relay does not run"
! id rayd-entry >/dev/null 2>&1 && [[ -z $(find /etc/systemd/system -name 'rayd-relay-entry*') ]] || fail "a plain relay has the entry's parts"
files >/root/before
[[ $(rayctl relay entry) == "entry off"* ]] || fail "the state of a relay without an entry"
step "a relay, without its entry"

# The client at the entry, under the certificate it serves now.
client() {
	openssl x509 -in /etc/raycontrol/relay-entry/current.pem >$sh/entry.pem
	wait_for 40 "$1: the exit has no report of the entry" grep -Eq "\"port\": *$port" $sh/relays.json
	ip netns exec c env RAYCONTROL_RELAY_E2E_ROLE=entry-client RAYCONTROL_RELAY_DIR=$sh RAYCONTROL_RELAY_ADDR=$relay_client \
		RAYCONTROL_RELAY_ENTRY_PORT=$port RAYCONTROL_RELAY_EXIT=$exit_ip /opt/rc/api.test -test.run TestRelayEntryE2ERole -test.v >/root/client.log 2>&1 ||
		{ cat /root/client.log; fail "$1: the client at the entry"; }
	# Its grant ends: the next client starts at a closed port.
	systemctl restart rayspa
	wait_for 60 "$1: the units did not follow rayspa" active
	sleep 5
	steady "$1, after rayspa's restart"
}
certs() { rayctl relay entry | awk '$1 == "certificate" {print $2}' | tr '\n' ' '; }

rayctl relay entry on -port $port -public-addr 1.1.1.1 || fail "rayctl relay entry on"
steady "on"
wait_for 60 "the exit has not taken the certificates" grep -q '"taken":\["' /var/lib/rayd-relay/entry-state.json
rayctl relay entry
client "on"
step "on: the units run, the client is through"

# Who reads what.
key=/etc/raycontrol/relay-entry
for u in rayd rayd-entry rayd-entry-sock nobody; do
	for f in $key/current.pem $key/spare.pem $key/entry.json; do
		! runuser -u $u -- cat "$f" >/dev/null 2>&1 || fail "$u reads $f"
	done
done
d=/var/lib/raycontrol-entry
runuser -u rayd-entry -- cat $d/users/users.json >/dev/null || fail "the entry does not read its users"
runuser -u rayd-entry-sock -- cat $d/attest/entry-attest.json >/dev/null || fail "the helper does not read its input"
! runuser -u rayd-entry -- ls $d/attest >/dev/null 2>&1 || fail "the entry reads the chains"
! runuser -u rayd-entry-sock -- ls $d/users >/dev/null 2>&1 || fail "the helper reads the users"
! runuser -u rayd-entry -- touch $d/users/x 2>/dev/null || fail "the entry writes its own users"
! runuser -u nobody -- ls /run/raycontrol-entry >/dev/null 2>&1 || fail "anyone reaches the helper's sockets"
for u in rayd-relay-entry rayd-relay-entry-sock; do
	pid="$(systemctl show -p MainPID --value $u)"
	[[ $(awk '$1 == "CapEff:" {print $2}' "/proc/$pid/status") == 0000000000000000 ]] || fail "$u has capabilities"
	[[ $(systemctl show -p MemoryMax --value $u) != infinity ]] || fail "$u has no memory limit"
done
step "each reads its own files, and no key but the entry its current one"

read -ra was <<<"$(certs)"
rayctl relay entry rotate-key || fail "rotate-key"
read -ra now <<<"$(certs)"
[[ ${now[0]} == "${was[1]}" && ${now[2]} == "${was[0]}" && ${#now[@]} == 3 ]] || fail "rotate-key: ${was[*]} became ${now[*]}"
steady "rotate-key"
client "rotate-key"
! rayctl relay entry rotate-key >/dev/null 2>&1 || fail "another rotation within 72 hours"
was=("${now[@]}")
rayctl relay entry rotate-key -now || fail "rotate-key -now"
read -ra now <<<"$(certs)"
[[ ${now[0]} == "${was[1]}" ]] || fail "rotate-key -now: ${was[*]} became ${now[*]}"
steady "rotate-key -now"
client "rotate-key -now"
step "both rotations: the client is through under the new certificate"

rayctl relay entry boot-key add "$(printf 'ab%.0s' {1..32})" -name test
rayctl relay entry patch-age 24
echo '{"entries":{}}' >/root/list.json
sleep 1; touch /root/list.json
rayctl relay entry status-list import /root/list.json
runuser -u rayd-entry-sock -- cat $d/attest/revocation.json >/dev/null || fail "the helper does not read the list"
rayctl relay entry | tee /root/state
grep -q '^revocations  file' /root/state && grep -q '^patch age    24' /root/state && grep -q '^boot key .* test$' /root/state || fail "the state"
steady "the helper's settings"
step "boot keys, patch age, the revocation list from a file"

systemctl stop rayspa
! systemctl is-active --quiet rayd-relay-entry && ! systemctl is-active --quiet rayd-relay-entry-sock || fail "the entry runs without rayspa's table"
systemctl start rayspa
wait_for 60 "the entry did not come back with rayspa" active
step "no entry without rayspa"

read -ra was <<<"$(certs)"
rayctl install -relay $sh/relay.bundle >/root/install.log 2>&1 || { cat /root/install.log; fail "install -relay again"; }
grep -q "Its entry is on tcp/$port" /root/install.log || { cat /root/install.log; fail "the entry after an install again"; }
[[ $(certs) == "${was[*]} " ]] || fail "other certificates after an install again"
steady "install again"
rayctl relay entry on || fail "on again"
[[ $(certs) == "${was[*]} " ]] || fail "other certificates after on again"
client "install again"
rayctl update status | grep '^entry ' || fail "rayctl update status has no entry"
step "an install again keeps the entry"

# A key change cut short by a power cut: the wrong key in current.pem.
mv $key/current.pem $key/x && mv $key/spare.pem $key/current.pem && mv $key/x $key/spare.pem
systemctl restart rayd-relay-entry || true
sleep 3
journalctl --no-pager -n 20 -u rayd-relay-entry | grep -q "not the current one of root's settings" || fail "the entry takes a key its settings do not name"
systemctl is-active --quiet rayspa rayd-relay rayd-relay-entry-sock || fail "the relay with an entry that does not start"
rayctl install -relay $sh/relay.bundle >/root/install.log 2>&1 || { cat /root/install.log; fail "install -relay after a cut"; }
[[ $(certs) == "${was[*]} " ]] || fail "other certificates after a cut"
steady "after a cut"
client "after a cut"
step "a key change cut short: not served, finished by the next install"

# A second public address: no country for the entry, and rayd relay runs.
rayctl relay entry on >/dev/null || fail "on again"
sed -i '/"public_addr"/d' $key/entry.json
ip addr add 1.1.1.1/32 dev lo; ip addr add 8.8.8.8/32 dev lo
systemctl restart rayd-relay
sleep 5
[[ $(systemctl show -p NRestarts --value rayd-relay) == 0 ]] && systemctl is-active --quiet rayd-relay || fail "a second public address takes rayd relay down"
rayctl relay entry | grep -q '^entry .*waiting (the relay.s public address is not known' || fail "the entry with two public addresses"
ip addr del 1.1.1.1/32 dev lo; ip addr del 8.8.8.8/32 dev lo
rayctl relay entry on -public-addr 1.1.1.1 >/dev/null || fail "on with the address named"
step "a second public address: the entry waits, the relay goes on"

# An update keeps the entry, and so does its rollback; the entry turned
# off since stays off through one, and one turned on since goes.
back() { # WHAT
	rayctl update -rollback -yes >/root/rollback.log 2>&1 || { cat /root/rollback.log; fail "$1: the rollback"; }
	systemctl is-active --quiet rayspa rayd-relay && systemctl is-enabled --quiet rayspa rayd-relay || { cat /root/rollback.log; fail "$1: the relay after the rollback"; }
	nft list table inet raycontrol >/dev/null || fail "$1: no table after the rollback"
}
gone() { # WHAT: nothing of the entry but settings that say off
	! systemctl is-active --quiet rayd-relay-entry && ! systemctl is-active --quiet rayd-relay-entry-sock || fail "$1: the entry runs"
	[[ -z $(find /etc/systemd/system -name 'rayd-relay-entry*') && ! -e $d && ! -e $key/current.pem && ! -e $key/spare.pem ]] || fail "$1: the entry's parts are left"
	[[ $(rayctl relay entry) == "entry off"* ]] || fail "$1: the state"
}
update() { rayctl update -local /opt/rc -yes >/root/update.log 2>&1 || { cat /root/update.log; fail "$1: rayctl update"; }; }
update "with the entry"
steady "an update"
back "on in both"
wait_for 20 "the entry after a rollback" active
[[ $(certs) == "${was[*]} " ]] || fail "other certificates after a rollback"
update "with the entry again"
rayctl relay entry off >/dev/null
back "off since the update"
gone "off since the update"
update "without the entry"
rayctl relay entry on -port $port -public-addr 1.1.1.1 >/dev/null || fail "on after an update"
back "on since the update"
gone "on since the update"
rayctl relay entry on -port $port -public-addr 1.1.1.1 >/dev/null || fail "on after the rollback"
steady "on after the rollback"
step "updates and rollbacks: the entry as root has it now, the relay always"

rayctl install -relay $sh/relay.bundle >/root/install.log 2>&1 || { cat /root/install.log; fail "install -relay before off"; }
rayctl relay entry off
files >/root/after
# Root's list of keys taken back stays, and nothing else.
grep -v ' /etc/raycontrol/relay-entry/entry.json$' /root/after | diff /root/before - || fail "off leaves something else than before on"
[[ $(tr -d ' \n' </etc/raycontrol/relay-entry/entry.json) =~ ^\{\"v\":1,\"on\":false,\"revoked\":\[[^]]*\]\}$ ]] || fail "what off keeps: $(cat /etc/raycontrol/relay-entry/entry.json)"
systemctl is-active --quiet rayspa rayd-relay || fail "the relay does not run after off"
wait_for 20 "the exit does not have the entry off" grep -Eq '"state": *"off"' $sh/relays.json
step "off: the relay as it was"

rayctl relay entry on -public-addr 1.1.1.1 >/dev/null || fail "on after off"
rayctl relay entry off >/dev/null || fail "off after on"
again="$(rayctl relay entry off)" # whole: a reader that stops early would end rayctl
[[ $again == *"off here already"* ]] || fail "off twice: $again"
# The exit takes 12 reports a minute (§11.3), and this went faster.
wait_for 70 "on after off twice" rayctl relay entry on -public-addr 1.1.1.1
rayctl uninstall -yes >/root/uninstall.log 2>&1 || { cat /root/uninstall.log; fail "uninstall"; }
left="$(find / -xdev \( -name '*rayd-relay-entry*' -o -name 'raycontrol-entry*' -o -name 'relay-entry' -o -name 'raycontrol-relay-entry*' \) -not -path '/proc/*' 2>/dev/null; ls -d /run/raycontrol-entry /run/rayd-relay-entry* 2>/dev/null || true
	getent passwd rayd-entry rayd-entry-sock || true; getent group rayd-entry rayd-entry-sock || true)"
[[ -z $left ]] || fail "uninstall leaves: $left"
step "uninstall leaves nothing of the entry"
echo "entry vm: PASS"

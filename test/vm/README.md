# test/vm: a local node bench on QEMU/KVM

A node VM on a real kernel, systemd, nftables and cgroup v2, on a host
where Docker is not at hand, and the shared stand for the client's interop:
one long-lived node, `rc-node` at 203.0.113.10, that tools on the host reach
over the bench bridge. CI keeps test/install (Docker); nothing here changes
it. Phase 1 of the plan: `up`, `down`, `status`, `node`, `ssh` (and
`device`), the proxy, a debian13 base image, the long-lived node. The
network is isolated unless switched to NAT (`net`, below).

    test/vm/bench.sh up                   network, pool, proxy, base image
    test/vm/bench.sh net [isolated|nat]   the network's mode; with one, switches to it
    test/vm/bench.sh node                 rc-node from this checkout; prints how to reach it
    test/vm/bench.sh device NAME [FILE]   an enrolled device's bundle, to FILE (0600)
    test/vm/bench.sh ssh [COMMAND...]     root on the node, over AF_VSOCK
    test/vm/bench.sh node reset|destroy
    test/vm/bench.sh status
    test/vm/bench.sh down [-purge]        removes everything the bench created

## Base images

Debian's cloud images carry no signature: cloud.debian.org publishes a
`SHA512SUMS` for each build and signs none of them. The bench therefore
takes a dated build only, never `latest/`, and pins its URL and SHA-512 in
[images.lock](images.lock): trust on first use, the value taken over HTTPS
from the build's `SHA512SUMS` and cross-checked from a second network.
bench.sh checks the download against the pinned value alone and fetches no
checksum file at run time. Changing a pin (a newer build) goes through
review like any other pin.

debian12 (bookworm, for test/install's throwaway nodes) is the `generic`
image, not `genericcloud`: bookworm's cloud kernel has no AHCI driver
(`CONFIG_SATA_AHCI` unset), so it never sees the seed ISO on the q35
machine's SATA CD-ROM and cloud-init does not run.

Ubuntu (ubuntu2404, for test/install's throwaway nodes) the same way: a
dated release directory of cloud-images.ubuntu.com, never `current/`, its
SHA-256 from that release's `SHA256SUMS`, cross-checked from a second
network. Ubuntu signs `SHA256SUMS` (`SHA256SUMS.gpg`); the bench does not
check that signature yet.

Rocky (rocky9, rocky10) from a versioned release directory of
dl.rockylinux.org (`pub/rocky/9.9/images/x86_64/`, never a `.latest`
name), its SHA-256 from the image's `CHECKSUM`, cross-checked from a
second network. A release stays under `pub/` only while it is current:
once the next point release ships, it is under `vault/rocky/` alone and
`pub/` answers 404, for the image and for the node's dnf. Then the pin's
URL moves from `/pub/rocky/` to `/vault/rocky/` (one images.lock edit;
the nodes' dnf follows the pin's tree), or the pin is bumped to the new
release. Rocky signs `CHECKSUM` with a detached signature
(`CHECKSUM.asc`, a signature packet alone), and bench.sh
checks the signature at each download: gpgv with the release key of the
major version in [keys](keys) (`RPM-GPG-KEY-Rocky-9`, `-10`, as
dl.rockylinux.org/pub/rocky publishes them), whose fingerprints bench.sh
pins (`ROCKY_KEY_FPR`, as rockylinux.org/resources/gpg-key-info gives them;
git.rockylinux.org's rocky-release has the same keys); then the signed
line must name the pinned hash. `up` uploads every image of images.lock
that the pool lacks, as `NAME.qcow2`.

## What it creates, and nothing else

All on `qemu:///system`, all named `rc-*`, no sudo:

- network `rc-bench`: bridge `rcbr0`, 203.0.113.1/24 on the host, no
  DHCP, not autostarted. Isolated by default (no `<forward>`, DNS off), so
  libvirt runs no dnsmasq for it (`up` checks and stops the network if one
  starts); in NAT mode `<forward mode='nat'/>` and DNS on, a dnsmasq of
  libvirt's on 203.0.113.1:53 (NAT mode, below). No
  IPv6: for a network without an IPv6 address libvirt sets `disable_ipv6`
  on the bridge, so rcbr0 has not even a link-local address (SPA over IPv6
  below). libvirt adds its own firewall rules for the bridge, as for any
  network it manages.
- pool `rc-bench`, a directory pool at /var/lib/libvirt/images/rc-bench
  that libvirtd creates: the base image, each VM's overlay (qcow2 over the
  base) and its cloud-init seed ISO.
- network `rc-bench-hop`, bridge `rcbr0h`, no address: only during a
  switch of the mode (`net`), for the running domains' NICs; removed after
  it, or by `down`.
- domain `rc-node`: 2 vCPU, 2 GiB, a 10 GiB overlay, a virtio NIC on the
  bridge `rcbr0` with 203.0.113.10/24 from cloud-init (no gateway, no
  DNS; in NAT mode a default route and resolver on 203.0.113.1 from
  /etc/netplan/90-rc-bench.yaml, below), a vsock device, a VGA (Debian's BIOS GRUB resets the machine at
  "Booting" without one). The NIC is `type='bridge'`, not
  `type='network'`: for the latter libvirt keeps a MAC list in
  /var/lib/libvirt/dnsmasq, which does not exist on this host. Domains carry a metadata element of the bench; `down`
  removes only domains named `rc-*` that have it.
- the proxy, a process of the calling user (no unit).

`down` destroys and undefines the domains (`--managed-save --nvram
--remove-all-storage`), deletes the volumes, the pool and its directory,
stops the proxy and removes the network (and `rc-bench-hop`, if a failed
switch left it). It may be run any number of times. `-purge` also removes
the state and cache directories below.

Host settings: none in isolated mode. Starting a NAT network makes libvirt
set `net.ipv4.ip_forward` to 1, and libvirt does not set it back when the
network stops. bench.sh cannot either without root: it writes the value it
found before its first NAT network to `ip_forward.before` in the state
directory, and if that was 0, `net isolated` and `down` say that it is 1
now and print the command to put it back (`sysctl -w
net.ipv4.ip_forward=0`, as root, if nothing else on the host forwards).
`down` keeps that file (only `down -purge` removes it), so a later NAT
network does not record libvirt's 1 as the host's value.
On this host it was 1 already.

Files: `~/.local/state/rc-bench` (0700): the bench's SSH key, the node's
host key, ssh_config and known_hosts, the install log (it holds the
emergency bundle), device bundles (`node/devices`, 0600), the proxy and
its log. `~/.cache/rc-bench`: verified downloads (image, xray build,
niko-server and slipstream-server).

## Packages without NAT: the proxy

In isolated mode the bench network has no route out. `proxy` (Go, this module) listens on
203.0.113.1:3128 only, bound to `rcbr0` (SO_BINDTODEVICE), and refuses a
wildcard address. It accepts clients from 203.0.113.0/24 only and goes to
an allowlist of host names only (deb.debian.org, security.debian.org;
archive.ubuntu.com, security.ubuntu.com for the ubuntu2404 throwaway
nodes; dl.rockylinux.org for rocky9 and rocky10; open to every client of
the bench like the rest),
CONNECT to 443 and GET/HEAD to 80, at public addresses only. It logs
method and host:port, never a path. cloud-init points apt at it
(`apt: proxy`), and dnf (`proxy=` in /etc/dnf/dnf.conf). Processes of the host itself can reach it too, from
203.0.113.1: acceptable on a single-owner host. In NAT mode the nodes
still take their packages through it: the same allowlist, the same seeds.

## NAT mode (bench.sh net)

    test/vm/bench.sh net              the mode: isolated or nat
    test/vm/bench.sh net nat          to NAT
    test/vm/bench.sh net isolated     back to isolated

For the client's tests against real destinations and DNS through a
tunnel, and test traffic from bench VMs to other servers, the network can
be switched to NAT: opt-in, isolated stays the default. `up` defines a new
network isolated and keeps the mode of an existing one, and says which;
`status` shows it (`network rc-bench: active, nat`). `net MODE` on a bench
without a network defines it in MODE.

In NAT mode the network is `<forward mode='nat'/>` with libvirt's DNS on:
libvirt masquerades 203.0.113.0/24 behind the host's own address and runs
a dnsmasq for rc-bench that answers DNS on 203.0.113.1:53 and forwards to
the host's resolver; still no DHCP. The nodes get a default route via
203.0.113.1 and 203.0.113.1 as their resolver:

- rc-node in /etc/netplan/90-rc-bench.yaml (`routes` and `nameservers`,
  matched by its MAC, merged with cloud-init's 50-cloud-init.yaml), which
  `node`, `node reset` and `net` write in NAT mode and remove in isolated
  mode, with `netplan apply` when it changes; then the default route is
  checked, and in NAT mode the node resolves deb.debian.org and connects
  to its port 443 (a warning if not: the host's FORWARD chain may drop
  what libvirt's rules accept).
- a throwaway node of transport.sh (test/install, pressure.sh, spa6.sh)
  in its seed's network config, from the mode when it is made; it says
  so (`vm: rc-bench is in NAT mode`). A test run in NAT mode is not
  hermetic: run test/install isolated.

What NAT means here: everything a bench node sends out leaves with this
host's public address. A node's tunnels, its DNS, test traffic to a
production node: the far end sees and logs this host. A knock that a
bench VM sends to another node opens it for the host's address, so for
the knock's TTL every process on the host and every bench VM reach what it
opened. libvirt's NAT forwards to whatever the host routes to, not only to
the internet. Nothing comes in: there is no port forward, from outside
the host the nodes are not reachable.

A switch: libvirt cannot change the forward mode of a running network, so
`net` destroys rc-bench and starts it again in the new mode, with its UUID
and the bridge's MAC kept. That deletes rcbr0 and makes it anew. Measured
on libvirt 11.3, with a throwaway VM on a test network: a running domain's
tap leaves the bridge with it, and libvirt puts it back neither at
`net-start` nor on `update-device --live` with the interface unchanged nor
on `domif-setlink` down and up; a detach and an attach do, but as a new
NIC, without the guest's address. A change of the NIC's bridge does it
(`update-device`, libvirt moves the tap). So `net` moves the NICs of every
running domain of the bench on rcbr0 (rc-node, throwaway nodes) to
`rc-bench-hop` (`rcbr0h`), switches, and moves them back: the guest keeps
its NIC, its address and its sockets and is cut off only meanwhile. A
running domain on rcbr0 that is not the bench's stops the switch. With a
new MAC on the bridge, a guest whose ARP entry for 203.0.113.1 was still
REACHABLE did not reach it in 10 seconds, until the entry was flushed:
hence the kept MAC. The proxy is bound to rcbr0 (SO_BINDTODEVICE), a link
that is new after the switch: it is restarted. After a failure, `net MODE`
again takes up the NICs left on the hop bridge and starts the proxy
(`status` shows rc-bench-hop while it is there). After the switch rc-node
gets the route and resolver of the new mode (a node that was off gets
them at the next `node`); a running throwaway node keeps those of its
seed, and a new one gets the new mode's.

Checked on this host (Docker active, `bridge-nf-call-iptables=1`,
`ip_forward=1`), with bench.sh's functions on a test network rc-nsw
(rcbr8, 198.51.100.1/24, sourced: bench.sh then defines its functions and
runs none) and transport.sh pointed at it (`VM_NET`, `VM_BRIDGE`,
`VM_HOST_IP`, `VM_PREFIX` set after sourcing): isolated, then nat, isolated,
isolated again (nothing to do), nat. A debian13 throwaway standing in for
rc-node (netplan file) and a rocky10 throwaway seeded in NAT mode
(NetworkManager): in NAT mode ping and HTTPS to 1.1.1.1, the system
resolver, UDP 53 to dnsmasq and to 1.1.1.1; in isolated mode none of it,
the gateway and the proxy in both; the NICs back on the bridge after each
switch. A failed switch, simulated (a NIC left on the hop bridge, the
proxy stopped), set right by `net` again. rc-bench and rc-node were not
switched.

## Control channel: SSH over AF_VSOCK

The node's perimeter drops SSH from the bench bridge after the install
(`-admin 192.0.2.1`, as test/install/run.sh), so the bench never uses the
network for control. cloud-init writes `rc-ssh-vsock.socket` (vsock port
2222, `Accept=yes`) and `rc-ssh-vsock@.service` (`sshd -i`); root logs in
with the bench key only (`disable_root: false`, `PermitRootLogin
prohibit-password`). The host key is made by the bench and pinned in
known_hosts. On the host:

    ssh -F ~/.local/state/rc-bench/node/ssh_config \
        -o ProxyCommand='socat - VSOCK-CONNECT:<cid>:2222' rc-node

(`bench.sh ssh` finds the CID itself.) `-F` keeps ~/.ssh/config out of it.
systemd 257's ssh generator may also put sshd on vsock port 22 of the
guest; the bench does not use it.

## The node

`node` builds rayd, rayspa and rayctl from this checkout (`CGO_ENABLED=0
go build -trimpath`), xray from the fork and commit of
deploy/versions.env with the go line of go.mod (`GOTOOLCHAIN=go1.27.5`), and takes niko-server and
slipstream-server from scripts/niko-server.sh and
scripts/slipstream-server.sh (hashes pinned in deploy/versions.env): the
BIN_DIR of test/install/run.sh. It installs them as run.sh does:
`RAYCONTROL_LOCAL_DIR=/opt/rc bootstrap.sh -host 203.0.113.10 -domain
example.test -admin 192.0.2.1 -services reality,dnstt,masterdns,slipstream`
(`RC_BENCH_SERVICES` changes the list), no Cloudflare, the site's
certificate from a throwaway openssl CA, and a user `bench` with those
services. A node whose
install did not finish is not reported as up: `node` asks for `node reset`.

From the host, which reaches 203.0.113.10 over `rcbr0` directly (host to
VM is INPUT/OUTPUT on the host, not FORWARD):

    test/vm/bench.sh device laptop
    ~/.local/state/rc-bench/node/bin/rayctl probe -redact @$HOME/.local/state/rc-bench/node/devices/laptop.rcdev

VM to VM over the bridge works: two throwaway VMs on rcbr0 reach each
other over ICMP and TCP, on the isolated rc-bench and on a NAT network,
with Docker on the host (br_netfilter loaded,
`bridge-nf-call-iptables=1`). Docker's FORWARD policy does not drop those
frames here, nor the NAT's traffic out (the host's FORWARD chain itself
is root's to read; not read). A VM gets no answer from rc-node to a ping
and no connection to its port 443 for another reason: rc-node's perimeter
(`table inet raycontrol`, input policy drop) admits no ICMP echo at all
(of ICMP only neighbour discovery, and replies to its own traffic), and
TCP 443 only from an address that knocked: set `allow4` (address .
protocol . port, with the knock's TTL). The host is in the same place:
its 203.0.113.1 reaches 443 after a knock of its own, as `rayctl probe`
or `rayctl knock` sends, and not before. A VM needs a knock from its own
address.

## test/install on a VM (TEST_TRANSPORT=vm)

Phase 2: test/install/run.sh runs against a throwaway VM of the bench
instead of a container. With the bench up:

    TEST_TRANSPORT=vm test/install/run.sh debian13 BIN_DIR

BIN_DIR as for CI (the install job's "Build raycontrol" step, xray,
niko-server, slipstream-server). Without TEST_TRANSPORT, or with
`docker`, everything is as before: lib.sh's transport functions
(`node_up`, `node_down`, `node_x`, `node_xi`, `node_cp`, `node_restart`,
`node_ip`, `client_run`, `net_create`, `net_rm`) run the Docker commands
the scripts ran themselves. With `vm` (test/vm/transport.sh):

- each node is a domain `rc-t-DISTRO-N` at 203.0.113.N, N from 100-199,
  leased under a lock in `~/.local/state/rc-bench/t/leases`; at most two
  at once (2 vCPU, 2 GiB each). Its overlay and seed are pool volumes
  `rc-t-DISTRO-N.qcow2` and `rc-t-DISTRO-N-seed.iso`. The run's EXIT
  trap removes domain, volumes and lease; a lease whose run is gone
  (killed before its trap) is swept with its domain by the next run.
  `TEST_KEEP=1` keeps the node until `bench.sh down`.
- cloud-init does what prepare.sh does for the image: the packages the
  cloud image lacks (nftables, polkitd, curl, openssl, ca-certificates;
  ufw on Ubuntu; polkit, firewalld on Rocky) through the bench's proxy,
  nftables.service enabled on Debian, firewalld enabled on Rocky with
  Rocky's own configuration. Rocky's dnf takes BaseOS and AppStream from
  one server alone, the release of the image on dl.rockylinux.org, in the
  tree of the image's pin
  (`baseurl=https://dl.rockylinux.org/pub/rocky/9.9/BaseOS/x86_64/os/`,
  or `vault/rocky/9.9/...`; no metalink, no mirror list): dnf.conf's `reposdir` names
  /etc/rc-bench/yum.repos.d, which holds those two; the stock repo files
  stay as they are. The node's own sshd on vsock port 2222 is the control channel
  (`node_x` quotes its arguments with `printf %q`; `ssh -n`; one
  multiplexed connection per node).
- the mounts `/opt/rc` and `/opt/install` are copies (root's, a+rX,
  go-w): read-only to the test by convention, not by the kernel.
- the client (`rayctl probe`, the remote enrollment) runs on the host,
  which is on the bench bridge, in a bubblewrap mount namespace with
  BIN_DIR at /opt/rc and an empty /root, as in its container.
- `node_restart` is `virsh reboot` (ACPI), until SSH answers from a new
  boot.
- TEST_MEMORY and TEST_CGROUP_ROOT are a container's and refused.

Distros so far: debian12, debian13, ubuntu2404, rocky9 and rocky10 pass,
SELinux enforcing on both Rocky systems, as Rocky ships them. ubuntu2404 needs
arngory/raycontrol#121: on a VM's own kernel ufw is enforced, and before it
ports added from an SSH session after the install reached raycontrol's ufw
profile but not ufw's loaded rules. debian12 passes on its stock kernel
(6.1.0-56-amd64, nft 1.0.6), which answers EINVAL to a map's keys tested
as a set's (`udp dport @rot_udp`): the perimeter table's redirects look
the port up in the map alone (`meta l4proto udp redirect to : udp dport
map @rot_udp`), and the table loads. This run is the only check on a 6.1
kernel: CI's debian12 container runs on the runner's newer kernel, which
takes either form. Each SSH login to a debian12 throwaway takes 25-45 s on
this bench (debian13's do not), hence vm_wait_ssh's 90 s a try.

### rocky9: a policy module for the bench's sshd

Rocky 9's policy (selinux-policy 38.1.86) denies sshd the socket that
systemd accepted on AF_VSOCK, under a dontaudit rule, so the journal shows
only `Connection closed by UNKNOWN port 65535` and no control channel
comes up. With dontaudit off (`semodule -DB`), each allowed in turn:

    avc:  denied  { read write } for comm="sshd" path="socket:[...]"
      scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023
      tcontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tclass=vsock_socket
    avc:  denied  { write } for comm="sshd-session" path="socket:[...]"
      scontext=system_u:system_r:sshd_net_t:s0-s0:c0.c1023
      tcontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tclass=vsock_socket
    avc:  denied  { getattr } for comm="sshd-session"
      scontext=system_u:system_r:sshd_t:s0-s0:c0.c1023
      tcontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tclass=vsock_socket
    avc:  denied  { read } for comm="sshd-session"
      scontext=system_u:system_r:sshd_net_t:s0-s0:c0.c1023
      tcontext=system_u:system_r:sshd_t:s0-s0:c0.c1023 tclass=vsock_socket

With all four allowed, a vsock login works and no vsock_socket denial is
left, dontaudit off.

Rocky 10's policy (42.1) allows it. The guest agent is no small way round
it (Rocky's qemu-ga allows no guest-exec, its commands run confined), so
a rocky9 throwaway node gets [selinux/rcbench_vsock.te](selinux/rcbench_vsock.te):
two allows on class vsock_socket, `sshd_t self { read write getattr }`
and `sshd_net_t sshd_t { read write }`, and nothing else; no permissive
domain, SELinux enforcing. cloud-init installs checkpolicy and
policycoreutils from the base repos (through the proxy), builds the module
with checkmodule and semodule_package and loads it with `semodule -i`
before the vsock socket starts. It exists for the bench's control channel
alone and lives only in the bench's rocky9 VMs: raycontrol's install
neither ships nor loads it, and a real Rocky 9 host has no such module.

### upgrade.sh

    TEST_TRANSPORT=vm test/install/upgrade.sh debian13 BIN_DIR OLD_DIR [STEP_DIR]

BIN_DIR as CI's upgrade job builds it; OLD_DIR and STEP_DIR from
test/install/previous.sh, run on the host as in CI: it downloads the
releases from GitHub and checks their signature there, and the nodes get
copies, so the proxy needs no GitHub. The updated node and the fresh one
run at once, two throwaway VMs, each with its own lease and address
(`node_up` and `node_down` per node). /opt/rc, /opt/old, /opt/install and
/opt/step are copies; `xk`'s `docker exec -e K=V` is `env K=V` in the
command's argv on a VM, since SSH passes no environment. debian13 passes
from the latest release and from v0.10.2 by v0.15.0 and the latest
(`step/1`, `step/2`). The handoff variant needs minisign on the host
(handoff-release.sh), which this one lacks: not run.

### deps.sh

    TEST_TRANSPORT=vm test/install/deps.sh debian13

install_deps and remove_deps of the bootstrap on one throwaway VM made
from the distro's cloud image as it comes (`VM_BARE` in transport.sh), not
raycontrol-test:DISTRO: its seed brings the control channel and the
proxy's apt or dnf configuration alone, fetches no package lists, installs
none of prepare.sh's packages and enables no firewall service (rocky9 still
gets checkpolicy and policycoreutils for its policy module). The commands
the image lacks before install_deps are read on the VM, so the "before"
set is the cloud image's, not the Docker image's: nft on debian12, debian13,
rocky9 and rocky10; nothing on ubuntu2404, whose cloud image has curl, openssl,
nft and pkcheck already, so install_deps installs nothing there and only
the "deps ok" half is checked. debian12, debian13, ubuntu2404, rocky9 and
rocky10 pass. The check after
remove_deps is on commands: apt leaves what it pulled in automatically
(libnftables1 and libjansson4 on debian12 and debian13), dnf removes it. The proxy
refuses changelogs.ubuntu.com, which the Ubuntu image asks at boot; apt
does not need it. The EXIT trap removes the node (`TEST_KEEP=1` keeps it).

### prepare.sh

prepare.sh builds a Docker image, raycontrol-test:DISTRO. Under
TEST_TRANSPORT=vm there is no image to build: `bench.sh up` uploads the
cloud images and each node's cloud-init seed does what prepare.sh does,
at its first boot (above). prepare.sh refuses with TEST_TRANSPORT=vm.

## Memory under pressure (pressure.sh)

    test/vm/pressure.sh [-memory MIB] [-out DIR] [SCENARIO...]

docs/spec/memory-v1.md §5 (naive, DoH) and §7 on a real kernel: a
throwaway node `rc-t-pressure-N` (transport.sh with `VM_TAG=pressure`,
`VM_MEMORY_MIB` 1024 by default, 512 to 2048) installed from this checkout
with `-services reality`, the site's certificate from a throwaway CA, naive
and DoH, users u1..u12 (DoH tokens are a device's: u1 and u2 get one, their
links from `rayctl probe -links` on the host). The load is
[pressure](pressure) (Go, this module), from the host alone: every socket
bound to `rcbr0`, every peer in 203.0.113.0/24, under `ulimit -n 8192` and
`-v 8 GiB`, `GOMEMLIMIT=1GiB`; the tunnels' destination is a sink on
203.0.113.1 (port 18000 + 2 × (N − 100), and the next) that reads nothing
or writes without an end, 4 KiB socket buffers. Port 443 is "after the
knock": each scenario knocks first (`rayctl knock -ttl 30m`).

- `naive-h2`, `naive-h3`, `naive-h3-burst`, `naive-h3-after`: tunnels whose
  upload the destination never reads, 10 users;
- `naive-evict`: unread uploads at the budget, then 6 users' tunnels whose
  download the client never reads (16 KiB windows): the kernel's socket
  memory in naive's cgroup, real pressure, resets;
- `doh`: strangers over h2 (idle, and a header block left open with a
  1 MiB CONTINUATION one byte short), over h3, half and whole ClientHellos
  that stop, a token's connections over h2 and h3, Initials at 0 to 300
  a second from a pinned flow;
- by name only (speed-v1 §2.4): `naive-dl-h2`, `naive-dl-h3` (also
  `-TAG`): 16 downloads that the client reads (4 users × 2 connections ×
  2 streams) from a sink with the kernel's buffers, 60 s, with a curve of
  Mbit/s a second and naive's and the front's CPU time; `naive-lowat`:
  one h2 connection's 1 and 4 reading downloads with and without a UoT
  stream on it (`TCP_NOTSENT_LOWAT`), three runs each.

DIR (default `~/.local/state/rc-bench/pressure/DATE-MIBm`, 0700) gets the
node's readings before, during (every 5 s) and after each scenario:
naive's `rayctl metrics` (TrafficSnapshot.Memory), `rayctl conn-limit`,
memory.current/peak/max/high/events and memory.stat (sock, anon) of rayd,
rayspa, the front, naive and the data slice, NRestarts, sockstat,
`TcpExtTCPMemoryPressures` and its time; the
load's JSON lines; summary.txt. Links, tokens, the device bundles and the
install log stay there, 0600, never printed. The EXIT trap removes the node.
`PRESSURE_SERVE=1` keeps it for scenarios named in DIR/run.req, until
DIR/stop.

## SPA over IPv6 (spa6.sh)

    test/vm/spa6.sh [-out DIR]

The knock over IPv6 on a throwaway node `rc-t-spa6-N` (debian13,
installed from this checkout as test/install/run.sh installs one,
`-services dnstt`, a user with a device). The bench network carries no
IPv6 (above), and giving it some is not a live change: `virsh net-update`
has no update of an `<ip>` element (libvirt answers "can't update 'ip'
section"), and the host's address on rcbr0 comes from libvirt at
`net-start` alone. So the client is inside the node: a network namespace
`rc6` on a veth pair, the node fd00:7263::1/64 and fe80::1 on `rc6n`, the
client fd00:7263::2-::d and fe80::2 on `rc6c`. Its packets meet the
node's perimeter as those of any interface but lo would (prerouting, the
input chain, NFLOG, `allow6`); the bridge, a NIC and NDP over it, and a
client on another kernel are not tested.

Each knock comes from an address of its own and is followed by a TCP
connection to the subscription's port ("after the knock", it listens on
both families): from that address it passes the perimeter, from any other
it is dropped; and by `nft list set inet raycontrol allow6`. Checked:

- `rayctl knock -addr fd00:7263::1` over udp, tls and tcp opens for its
  source alone: not for another address of the /64, not for IPv4
  (`allow4` stays empty, the host's 203.0.113.1 does not reach the port);
- refused, with the reason in rayspa's journal (`rayctl debug on`): a
  revoked device, a wrong key, a packet two minutes old, a v3 packet for
  another address, the same bytes again from another address (a replay).
  The packets rayctl does not send come from [spa6](spa6) (Go, this
  module; every address in fd00:7263::/64), whose own valid packet, and a
  v2 one over the TCP carrier, do open;
- a grant of 20 s is there at 15 s and gone at 23 s, the port with it;
- `rayctl knock -addr 'fe80::1%rc6c'` (link-local with a zone, not a
  production case) opens the port, but rayctl reports "did not open": its
  subscription check puts the zone in the URL unescaped
  (`https://[fe80::1%rc6c]:PORT/sub/v1`, "invalid URL escape"). The script
  says so and does not fail on it.

The device bundles stay on the node (0600); DIR (default
`~/.local/state/rc-bench/spa6/DATE`, 0700) gets summary.txt, the knocks'
output, rayspa's journal and the install log (it holds the emergency
bundle, 0600, never printed). The EXIT trap removes the node.

IPv6 on the bridge itself (host to VM over fd00:7263::/64) needs the
network redefined: `<ip family='ipv6' address='fd00:7263::1'
prefix='64'/>` in bench.sh's network, then `net-destroy`, `net-define`,
`net-start`, and fd00:7263::N/64 in each node's network-config. libvirt
does not put the taps of running domains back on the new rcbr0 by itself;
`net` (NAT mode, above) shows how. Whether libvirt then starts a dnsmasq
for router advertisements (which `up` refuses in isolated mode) is not
checked.

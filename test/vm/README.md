# test/vm: a local node bench on QEMU/KVM

A node VM on a real kernel, systemd, nftables and cgroup v2, on a host
where Docker is not at hand, and the shared stand for the client's interop:
one long-lived node, `rc-node` at 203.0.113.10, that tools on the host reach
over the bench bridge. CI keeps test/install (Docker); nothing here changes
it. Phase 1 of the plan: `up`, `down`, `status`, `node`, `ssh` (and
`device`), the proxy, a debian13 base image, the long-lived node.

    test/vm/bench.sh up                   network, pool, proxy, base image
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

## What it creates, and nothing else

All on `qemu:///system`, all named `rc-*`, no sudo:

- network `rc-bench`: bridge `rcbr0`, 203.0.113.1/24 on the host, isolated
  (no `<forward>`), DNS off and no DHCP, so libvirt runs no dnsmasq for it
  (`up` checks and stops the network if one starts); not autostarted. No
  IPv6 for now. libvirt adds its own firewall rules for the bridge, as for
  any network it manages.
- pool `rc-bench`, a directory pool at /var/lib/libvirt/images/rc-bench
  that libvirtd creates: the base image, each VM's overlay (qcow2 over the
  base) and its cloud-init seed ISO.
- domain `rc-node`: 2 vCPU, 2 GiB, a 10 GiB overlay, a virtio NIC on the
  bridge `rcbr0` with 203.0.113.10/24 from cloud-init (no gateway, no
  DNS), a vsock device, a VGA (Debian's BIOS GRUB resets the machine at
  "Booting" without one). The NIC is `type='bridge'`, not
  `type='network'`: for the latter libvirt keeps a MAC list in
  /var/lib/libvirt/dnsmasq, which does not exist on this host. Domains carry a metadata element of the bench; `down`
  removes only domains named `rc-*` that have it.
- the proxy, a process of the calling user (no unit).

`down` destroys and undefines the domains (`--managed-save --nvram
--remove-all-storage`), deletes the volumes, the pool and its directory,
stops the proxy and removes the network. It may be run any number of
times. `-purge` also removes the state and cache directories below.

Files: `~/.local/state/rc-bench` (0700): the bench's SSH key, the node's
host key, ssh_config and known_hosts, the install log (it holds the
emergency bundle), device bundles (`node/devices`, 0600), the proxy and
its log. `~/.cache/rc-bench`: verified downloads (image, xray build,
niko-server and slipstream-server).

## Packages without NAT: the proxy

The bench network has no route out. `proxy` (Go, this module) listens on
203.0.113.1:3128 only, bound to `rcbr0` (SO_BINDTODEVICE), and refuses a
wildcard address. It accepts clients from 203.0.113.0/24 only and goes to
an allowlist of host names only (deb.debian.org, security.debian.org),
CONNECT to 443 and GET/HEAD to 80, at public addresses only. It logs
method and host:port, never a path. cloud-init points apt at it
(`apt: proxy`). Processes of the host itself can reach it too, from
203.0.113.1: acceptable on a single-owner host.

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
deploy/versions.env with the go line of go.mod (`GOTOOLCHAIN=go1.27.4`), and takes niko-server and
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

VM-to-VM over the bridge is not relied on: bridged frames pass the host's
FORWARD chain (br_netfilter), which Docker's policy drops.

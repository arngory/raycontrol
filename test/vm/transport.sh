# shellcheck shell=bash
# The vm transport of test/install (TEST_TRANSPORT=vm, test/vm/README.md):
# each node a throwaway domain of the VM bench, rc-t-DISTRO-N at
# 203.0.113.N (N in 100-199, one lease each), a qcow2 overlay over the
# bench's base image and a cloud-init seed of its own, both pool volumes
# named after the domain; root over SSH on AF_VSOCK as bench.sh reaches
# rc-node, so the node's perimeter never sees the control channel.
# Sourced by test/install/lib.sh, which defines die and log. The bench
# must be up (test/vm/bench.sh up). Nothing here touches a domain or a
# volume whose name is not rc-t-*.

# As in bench.sh.
VM_URI=qemu:///system
VM_NET=rc-bench
VM_POOL=rc-bench
VM_BRIDGE=rcbr0
VM_HOST_IP=203.0.113.1
# A node's address is $VM_PREFIX.N.
VM_PREFIX=203.0.113
VM_PROXY_PORT=3128
VM_VSOCK_PORT=2222
VM_META_NS=https://github.com/arngory/raycontrol/test/vm
VM_LOCK=$(dirname "${BASH_SOURCE[0]}")/images.lock
# rocky9's policy keeps sshd off the AF_VSOCK socket: this module lets it
# (test/vm/README.md), in the bench's rocky9 VMs alone.
VM_SELINUX_TE=$(dirname "${BASH_SOURCE[0]}")/selinux/rcbench_vsock.te
VM_STATE=${RC_BENCH_STATE:-$HOME/.local/state/rc-bench}
# A throwaway node's size, and how many may run at once (this host's share).
# A script may set VM_MEMORY_MIB after sourcing (test/vm/pressure.sh).
VM_VCPUS=2
VM_MEMORY_MIB=2048
VM_DISK=10G
VM_MAX=2
VM_FIRST=100
VM_LAST=199
# VM_BARE=1 (set after sourcing, test/install/deps.sh): the node is the
# cloud image as it comes, not raycontrol-test:DISTRO: its seed brings the
# bench's control channel and package proxy alone, none of prepare.sh's
# packages and no firewall service enabled.
VM_BARE=""
# This run's state, one directory per node handle (the name the test
# scripts give a node): its domain, address, SSH config and host key.
VM_RUN=""

vm_v() { virsh -q -c "$VM_URI" "$@"; }

# vm_name_ok: a throwaway domain's name, and nothing else.
vm_name_ok() { [[ $1 =~ ^rc-t-[a-z0-9]+-[0-9]{3}$ ]]; }

# vm_destroy DOMAIN removes a throwaway domain and its two volumes.
vm_destroy() {
	local dom=$1 vol
	vm_name_ok "$dom" || die "vm: $dom is not a throwaway domain: left as it is"
	if vm_v dominfo "$dom" >/dev/null 2>&1; then
		vm_v metadata "$dom" "$VM_META_NS" >/dev/null 2>&1 || die "vm: $dom is not the bench's: left as it is"
		if [[ $(vm_v domstate "$dom" 2>/dev/null) != "shut off" ]]; then
			vm_v destroy "$dom" >/dev/null 2>&1 || true
		fi
		vm_v undefine "$dom" >/dev/null
	fi
	for vol in "$dom.qcow2" "$dom-seed.iso"; do
		if vm_v vol-info --pool "$VM_POOL" "$vol" >/dev/null 2>&1; then
			vm_v vol-delete --pool "$VM_POOL" "$vol" >/dev/null
		fi
	done
}

# vm_lease DISTRO prints a free N and leases it to this run ($$), under
# the bench's lock: "N DOMAIN PID" lines in t/leases. A lease whose run
# is gone takes its domain with it (a run killed before its trap ran).
# With TEST_KEEP, vm_up sets the lease's PID to 0 once the domain runs:
# the node stays for a look until bench.sh down removes it. At most
# VM_MAX leases at once; an N with a domain or volume of that number is
# not taken, leased or not.
vm_lease() {
	local distro=$1
	mkdir -p "$VM_STATE/t"
	(
		flock -w 120 9 || die "vm: no lock on $VM_STATE/t/lock"
		local leases=$VM_STATE/t/leases n dom pid live=() used=() doms vols
		touch "$leases"
		doms="$(vm_v list --all --name)"
		vols="$(vm_v vol-list --pool "$VM_POOL" | awk '{print $1}')"
		while read -r n dom pid; do
			[[ -n ${n:-} ]] || continue
			if [[ $pid == 0 ]]; then
				# Kept: until its domain is gone (bench.sh down).
				grep -qx "$dom" <<<"$doms" || continue
			elif ! kill -0 "$pid" 2>/dev/null; then
				echo "vm: $dom of a run that is gone: removed" >&2
				vm_destroy "$dom"
				continue
			fi
			live+=("$n $dom $pid")
			used+=("$n")
		done <"$leases"
		((${#live[@]} < VM_MAX)) || die "vm: $VM_MAX throwaway nodes run already: ${live[*]}"
		for ((n = VM_FIRST; n <= VM_LAST; n++)); do
			[[ " ${used[*]} " == *" $n "* ]] && continue
			# Nor one that libvirt has without a lease.
			grep -Eq "^rc-t-[a-z0-9]+-$n\$" <<<"$doms" && continue
			grep -Eq "^rc-t-[a-z0-9]+-$n(\.qcow2|-seed\.iso)\$" <<<"$vols" && continue
			break
		done
		((n <= VM_LAST)) || die "vm: no free address in .$VM_FIRST-.$VM_LAST"
		live+=("$n rc-t-$distro-$n $$")
		printf '%s\n' "${live[@]}" >"$leases.new"
		mv "$leases.new" "$leases"
		echo "$n"
	) 9>"$VM_STATE/t/lock"
}

# vm_release DOMAIN drops the domain's lease; vm_release DOMAIN keep
# gives it PID 0 (TEST_KEEP).
vm_release() {
	local dom=$1 keep=${2:-}
	(
		flock -w 120 9 || die "vm: no lock on $VM_STATE/t/lock"
		local leases=$VM_STATE/t/leases n d pid
		[[ -f $leases ]] || exit 0
		while read -r n d pid; do
			[[ -n ${n:-} ]] || continue
			if [[ $d != "$dom" ]]; then
				echo "$n $d $pid"
			elif [[ -n $keep ]]; then
				echo "$n $d 0"
			fi
		done <"$leases" >"$leases.new"
		mv "$leases.new" "$leases"
	) 9>"$VM_STATE/t/lock"
}

# vm_rocky_tree DISTRO: the release tree of DISTRO's image in images.lock,
# pub/ or vault/ as the image's URL has it
# (https://dl.rockylinux.org/pub/rocky/9.9 from .../pub/rocky/9.9/images/...).
vm_rocky_tree() {
	awk -v n="$1" '$1 == n {print $2}' "$VM_LOCK" |
		sed -nE 's#^(https://dl\.rockylinux\.org/(pub|vault)/rocky/[0-9]+\.[0-9]+)/images/.*$#\1#p'
}

# vm_mode: the bench network's mode, nat or isolated (bench.sh net).
vm_mode() {
	if [[ -n $(vm_v net-dumpxml "$VM_NET" --xpath "//forward[@mode='nat']") ]]; then echo nat; else echo isolated; fi
}

# vm_seed DIR DISTRO N MODE writes DIR/seed.iso: as bench.sh's seed of rc-node
# (static address, apt through the bench's proxy, root's key alone, a host
# key made here, sshd on AF_VSOCK), with the packages prepare.sh puts in
# raycontrol-test:DISTRO that the cloud image lacks. The seed holds the
# host key: its files are 0600, the key itself goes once it is in.
#
# Rocky: dnf through the proxy (dnf.conf) from one server, the release of
# the image on dl.rockylinux.org, in the tree its URL names (pub/ or
# vault/; no metalink, no mirror list): dnf.conf's
# reposdir names a directory with BaseOS and AppStream alone, the stock
# repo files stay as they are. firewalld as prepare.sh has it: installed,
# enabled, Rocky's own configuration. rocky9: the policy module of
# selinux/rcbench_vsock.te, built and loaded before the vsock socket
# starts; SELinux stays enforcing. VM_BARE: none of prepare.sh's packages,
# no package lists fetched, no firewall service enabled; the proxy and,
# on rocky9, the policy module's tools as above. MODE nat: a default
# route and the resolver on $VM_HOST_IP (libvirt's dnsmasq), in the
# network config; isolated: neither. The node keeps them if the network
# switches later.
vm_seed() (
	umask 077
	local d=$1 distro=$2 n=$3 mode=$4 mac pkgs rel="" tree=""
	mac=$(printf '52:54:00:72:63:%02x' "$n")
	pkgs="nftables, polkitd, curl, openssl, ca-certificates"
	case $distro in
	ubuntu*) pkgs="$pkgs, ufw" ;;
	rocky*)
		# curl-minimal of the image provides curl; the full curl conflicts.
		pkgs="nftables, polkit, openssl, ca-certificates, firewalld"
		tree="$(vm_rocky_tree "$distro")"
		rel=${tree##*/}
		[[ -n $tree && ${rel%%.*} == "${distro#rocky}" ]] || die "vm: no Rocky release for $distro in $VM_LOCK"
		;;
	esac
	if [[ -n $VM_BARE ]]; then pkgs=""; fi
	local sel=""
	if [[ $distro == rocky9 ]]; then
		sel=1
		pkgs="${pkgs:+$pkgs, }checkpolicy, policycoreutils"
	fi
	ssh-keygen -q -t ed25519 -N '' -C "rc-t-$distro-$n" -f "$d/ssh_host_ed25519_key"
	cat >"$d/meta-data" <<-EOF
		instance-id: rc-t-$distro-$n-$(date +%s)
		local-hostname: node
	EOF
	cat >"$d/network-config" <<-EOF
		version: 2
		ethernets:
		  bench:
		    match:
		      macaddress: "$mac"
		    dhcp4: false
		    dhcp6: false
		    accept-ra: false
		    addresses: [$VM_PREFIX.$n/24]
	EOF
	if [[ $mode == nat ]]; then
		cat >>"$d/network-config" <<-EOF
			    routes:
			      - to: 0.0.0.0/0
			        via: $VM_HOST_IP
			    nameservers:
			      addresses: [$VM_HOST_IP]
		EOF
	fi
	{
		cat <<-EOF
			#cloud-config
			hostname: node
			manage_etc_hosts: true
			users: []
			disable_root: false
			ssh_pwauth: false
			ssh_authorized_keys:
			  - $(cat "$VM_STATE/id_ed25519.pub")
			ssh_deletekeys: true
			ssh_genkeytypes: [ed25519]
			ssh_keys:
			  ed25519_public: $(cat "$d/ssh_host_ed25519_key.pub")
			  ed25519_private: |
		EOF
		sed 's/^/    /' "$d/ssh_host_ed25519_key"
		if [[ -z $rel ]]; then
			cat <<-EOF
				apt:
				  proxy: http://$VM_HOST_IP:$VM_PROXY_PORT
				  https_proxy: http://$VM_HOST_IP:$VM_PROXY_PORT
			EOF
		fi
		cat <<-EOF
			package_update: $([[ -n $VM_BARE ]] && echo false || echo true)
			package_upgrade: false
		EOF
		if [[ -n $pkgs ]]; then echo "packages: [$pkgs]"; fi
		cat <<-EOF
			write_files:
			  - path: /etc/ssh/sshd_config.d/10-rc-bench.conf
			    content: |
			      PermitRootLogin prohibit-password
			      PasswordAuthentication no
			      KbdInteractiveAuthentication no
			  - path: /etc/systemd/system/rc-ssh-vsock.socket
			    content: |
			      [Unit]
			      Description=OpenSSH on AF_VSOCK port $VM_VSOCK_PORT (raycontrol VM bench)
			      [Socket]
			      ListenStream=vsock:4294967295:$VM_VSOCK_PORT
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
			  - path: /etc/modules-load.d/rc-bench.conf
			    content: |
			      # As on the CI runner, whose Docker has it loaded: conntrack's
			      # sysctl keys exist before raycontrol loads the module.
			      nf_conntrack
		EOF
		if [[ -n $rel ]]; then
			local r
			cat <<-EOF
				  - path: /etc/dnf/dnf.conf
				    append: true
				    content: |
				      proxy=http://$VM_HOST_IP:$VM_PROXY_PORT
				      reposdir=/etc/rc-bench/yum.repos.d
				  - path: /etc/rc-bench/yum.repos.d/rocky.repo
				    content: |
			EOF
			for r in BaseOS AppStream; do
				cat <<-EOF
					      [${r,,}]
					      name=Rocky Linux $rel - $r (raycontrol VM bench)
					      baseurl=$tree/$r/x86_64/os/
					      gpgcheck=1
					      gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-${distro#rocky}
					      enabled=1
				EOF
			done
		fi
		if [[ -n $sel ]]; then
			cat <<-EOF
				  - path: /etc/rc-bench/selinux/rcbench_vsock.te
				    content: |
			EOF
			sed 's/^/      /' "$VM_SELINUX_TE"
		fi
		cat <<-EOF
			runcmd:
			  - [modprobe, nf_conntrack]
		EOF
		if [[ -n $sel ]]; then
			# shellcheck disable=SC2016 # expands in the guest
			echo '  - [sh, -ec, '"'"'t=$(mktemp -d); checkmodule -M -m -o "$t/rcbench_vsock.mod" /etc/rc-bench/selinux/rcbench_vsock.te; semodule_package -o "$t/rcbench_vsock.pp" -m "$t/rcbench_vsock.mod"; semodule -i "$t/rcbench_vsock.pp"; rm -rf "$t"'"'"']'
		fi
		cat <<-EOF
			  - [systemctl, daemon-reload]
			  - [systemctl, enable, --now, rc-ssh-vsock.socket]
		EOF
		# prepare.sh: the stock /etc/nftables.conf loads at boot on Debian;
		# firewalld on Rocky.
		case ${VM_BARE:+bare}$distro in
		debian*) echo "  - [systemctl, enable, --now, nftables.service]" ;;
		rocky*) echo "  - [systemctl, enable, --now, firewalld.service]" ;;
		esac
	} >"$d/user-data"
	cloud-localds -N "$d/network-config" "$d/seed.iso" "$d/user-data" "$d/meta-data"
	rm -f "$d/ssh_host_ed25519_key" "$d/user-data"
)

# vm_ssh HANDLE [SSH ARGS...] COMMAND: root on the node, over AF_VSOCK.
vm_ssh() {
	local h=$1
	shift
	ssh -F "$VM_RUN/$h/ssh_config" "$@"
}

# vm_ssh_config HANDLE DOMAIN: the node's ssh_config, by its current CID.
vm_ssh_config() {
	local d=$VM_RUN/$1 dom=$2 cid
	cid="$(vm_v dumpxml "$dom" | sed -n "s/.*<cid auto='yes' address='\([0-9]*\)'.*/\1/p" | head -1)"
	[[ -n $cid ]] || die "vm: $dom has no vsock CID"
	cat >"$d/ssh_config" <<-EOF
		Host node
		  HostName $dom
		  User root
		  ProxyCommand socat - VSOCK-CONNECT:$cid:$VM_VSOCK_PORT
		  IdentityFile $VM_STATE/id_ed25519
		  IdentitiesOnly yes
		  IdentityAgent none
		  UserKnownHostsFile $d/known_hosts
		  GlobalKnownHostsFile /dev/null
		  HostKeyAlias $dom
		  StrictHostKeyChecking yes
		  BatchMode yes
		  ConnectTimeout 10
		  ServerAliveInterval 15
		  LogLevel ERROR
		  ControlPath $d/mux
		  ControlMaster no
	EOF
}

# vm_mux HANDLE start|stop: one SSH connection that the node's commands
# share (ControlMaster), started with its own stdio on /dev/null so that
# no command substitution waits on it.
vm_mux() {
	local h=$1
	case $2 in
	start) vm_ssh "$h" -o ControlMaster=yes -o ControlPersist=yes -f -N node </dev/null >/dev/null 2>&1 || true ;;
	stop)
		vm_ssh "$h" -O exit node >/dev/null 2>&1 || true
		rm -f "$VM_RUN/$h/mux"
		;;
	esac
}

# vm_wait_ssh HANDLE SECONDS [BOOT_ID]: until SSH answers (from another
# boot than BOOT_ID, if given). A try gets 90 s: a debian12 throwaway's
# login took 25-45 s on the bench, and a try cut short never answers.
vm_wait_ssh() {
	local h=$1 secs=$2 old=${3:-} id t0=$SECONDS
	while ((SECONDS - t0 < secs)); do
		if id="$(timeout 90 ssh -F "$VM_RUN/$h/ssh_config" -n -o ControlPath=none node cat /proc/sys/kernel/random/boot_id 2>/dev/null)" &&
			[[ -n $id && $id != "$old" ]]; then
			return 0
		fi
		sleep 2
	done
	return 1
}

vm_bench_up() {
	[[ $(vm_v net-info "$VM_NET" 2>/dev/null | awk '$1 == "Active:" {print $2}') == yes ]] || die "vm: the bench is not up (test/vm/bench.sh up)"
	[[ $(vm_v pool-info "$VM_POOL" 2>/dev/null | awk '$1 == "State:" {print $2}') == running ]] || die "vm: pool $VM_POOL is not running (test/vm/bench.sh up)"
	ss -Hltn "sport = :$VM_PROXY_PORT" | grep -qF "$VM_HOST_IP%$VM_BRIDGE:$VM_PROXY_PORT" || die "vm: the bench's proxy is not running (test/vm/bench.sh up)"
	[[ -r $VM_STATE/id_ed25519 ]] || die "vm: no bench key in $VM_STATE (test/vm/bench.sh up)"
}

# vm_up HANDLE NET IMAGE [-v SRC:DST:ro]...: a fresh node of IMAGE's
# system (raycontrol-test:DISTRO; DISTRO alone with VM_BARE, whose node
# is not that image), booted, cloud-init done, each SRC
# copied to DST (root's, a+rX, go-w: docker's :ro mount is read-only,
# this copy is not). NET has no meaning here.
vm_up() {
	local h=$1 distro=${3#raycontrol-test:}
	shift 3
	local copies=()
	while (($#)); do
		case $1 in
		-v)
			[[ ${2:-} == /*:/*:ro ]] || die "vm: a mount is SRC:DST:ro, not ${2:-nothing}"
			copies+=("${2%:ro}")
			shift 2
			;;
		*) die "vm: docker run $1 has no meaning for a VM" ;;
		esac
	done
	local base
	case $distro in
	debian12 | debian13 | ubuntu2404 | rocky9 | rocky10) base=$distro.qcow2 ;;
	*) die "vm: no base image for $distro yet" ;;
	esac
	vm_bench_up
	vm_v vol-info --pool "$VM_POOL" "$base" >/dev/null 2>&1 || die "vm: no base image $base in pool $VM_POOL (test/vm/bench.sh up)"
	if [[ -z $VM_RUN ]]; then
		mkdir -p "$VM_STATE/t"
		VM_RUN="$(mktemp -d "$VM_STATE/t/run.XXXXXX")"
	fi
	local d=$VM_RUN/$h n dom
	[[ ! -e $d ]] || die "vm: node $h is up already"
	mkdir -m 0700 "$d"
	# VM_TAG names the domain in place of the system (rc-t-pressure-N for
	# test/vm/pressure.sh); the image is the system's all the same.
	local tag=${VM_TAG:-$distro}
	[[ $tag =~ ^[a-z0-9]+$ ]] || die "vm: VM_TAG is lower-case letters and digits, not $tag"
	n="$(vm_lease "$tag")" || die "vm: no lease"
	dom=rc-t-$tag-$n
	echo "$dom" >"$d/domain"
	echo "$VM_PREFIX.$n" >"$d/ip"
	local mode
	mode="$(vm_mode)"
	vm_seed "$d" "$distro" "$n" "$mode" >/dev/null
	echo "$dom $(cut -d' ' -f1,2 "$d/ssh_host_ed25519_key.pub")" >"$d/known_hosts"
	log "vm: $dom at $VM_PREFIX.$n ($VM_VCPUS vCPU, $VM_MEMORY_MIB MiB, over $base)"
	if [[ $mode == nat ]]; then
		log "vm: $VM_NET is in NAT mode: $dom has a route out through this host and DNS on $VM_HOST_IP"
	fi
	vm_v vol-create-as "$VM_POOL" "$dom.qcow2" "$VM_DISK" --format qcow2 \
		--backing-vol "$base" --backing-vol-format qcow2 >/dev/null
	vm_v vol-create-as "$VM_POOL" "$dom-seed.iso" "$(stat -c %s "$d/seed.iso")" --format raw >/dev/null
	vm_v vol-upload --pool "$VM_POOL" "$dom-seed.iso" "$d/seed.iso"
	rm -f "$d/seed.iso"
	cat >"$d/domain.xml" <<-EOF
		<domain type='kvm'>
		  <name>$dom</name>
		  <metadata><rcb:bench xmlns:rcb='$VM_META_NS'>throwaway</rcb:bench></metadata>
		  <memory unit='MiB'>$VM_MEMORY_MIB</memory>
		  <currentMemory unit='MiB'>$VM_MEMORY_MIB</currentMemory>
		  <vcpu>$VM_VCPUS</vcpu>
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
		      <source pool='$VM_POOL' volume='$dom.qcow2'/>
		      <target dev='vda' bus='virtio'/>
		    </disk>
		    <disk type='volume' device='cdrom'>
		      <driver name='qemu' type='raw'/>
		      <source pool='$VM_POOL' volume='$dom-seed.iso'/>
		      <target dev='sda' bus='sata'/>
		      <readonly/>
		    </disk>
		    <interface type='bridge'>
		      <source bridge='$VM_BRIDGE'/>
		      <mac address='$(printf '52:54:00:72:63:%02x' "$n")'/>
		      <model type='virtio'/>
		    </interface>
		    <video><model type='vga'/></video>
		    <serial type='pty'/>
		    <console type='pty'><target type='serial'/></console>
		    <vsock model='virtio'><cid auto='yes'/></vsock>
		    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
		    <memballoon model='virtio'/>
		  </devices>
		</domain>
	EOF
	vm_v define "$d/domain.xml" >/dev/null
	vm_v start "$dom" >/dev/null
	if [[ -n ${TEST_KEEP:-} ]]; then vm_release "$dom" keep; fi
	vm_ssh_config "$h" "$dom"
	vm_wait_ssh "$h" 600 || die "vm: no SSH over vsock to $dom after 10 minutes (virsh -c $VM_URI console $dom)"
	vm_mux "$h" start
	local st=0
	vm_ssh "$h" -n node cloud-init status --wait >"$d/cloud-init.log" 2>&1 || st=$?
	# 2: done, with warnings (a deprecated key).
	if [[ $st != 0 && $st != 2 ]]; then
		cat "$d/cloud-init.log" >&2
		die "vm: cloud-init failed in $dom"
	fi
	local c
	for c in "${copies[@]}"; do
		vm_cp "${c%%:*}" "$h" "${c#*:}"
	done
	if [[ -n ${TEST_KEEP:-} ]]; then
		log "vm: $dom stays (TEST_KEEP; bench.sh down removes it): ssh -F $d/ssh_config node"
	fi
}

# vm_down HANDLE: the node's domain, volumes and lease go.
vm_down() {
	local h=$1 d dom
	[[ -n $VM_RUN && -d $VM_RUN/$1 ]] || return 0
	d=$VM_RUN/$h
	vm_mux "$h" stop
	if [[ -f $d/domain ]]; then
		dom=$(<"$d/domain")
		vm_destroy "$dom"
		vm_release "$dom"
	fi
	rm -rf "$d"
	rmdir "$VM_RUN" 2>/dev/null || true
}

vm_x() {
	local h=$1
	shift
	vm_ssh "$h" -n node "$(printf '%q ' "$@")"
}

vm_xi() {
	local h=$1
	shift
	vm_ssh "$h" node "$(printf '%q ' "$@")"
}

# vm_cp SRC HANDLE DST: the directory SRC's content as DST (replaced).
vm_cp() {
	local src=$1 h=$2 dst=$3
	tar -C "$src" -cf - . | vm_ssh "$h" node "$(printf 'rm -rf %q && mkdir -p %q && tar --no-same-owner -C %q -xf - && chmod -R a+rX,go-w %q' "$dst" "$dst" "$dst" "$dst")" ||
		die "vm: copying $src to $dst"
}

# vm_restart HANDLE: a reboot of the guest (ACPI), until SSH answers from
# the new boot.
vm_restart() {
	local h=$1 d=$VM_RUN/$1 dom boot
	dom=$(<"$d/domain")
	boot="$(vm_x "$h" cat /proc/sys/kernel/random/boot_id)" || die "vm: $dom does not answer before its reboot"
	vm_mux "$h" stop
	vm_v reboot "$dom" >/dev/null
	vm_ssh_config "$h" "$dom"
	vm_wait_ssh "$h" 300 "$boot" || die "vm: $dom did not come back from its reboot"
	vm_mux "$h" start
}

vm_ip() { cat "$VM_RUN/$1/ip"; }

# vm_client BIN COMMAND...: the probe "container" on the host, which is
# on the bench bridge: COMMAND sees BIN at /opt/rc and an empty /root, as
# in docker run -v BIN:/opt/rc:ro, in a mount namespace of its own
# (bubblewrap, no privileges).
vm_client() {
	local bin=$1
	shift
	bwrap --dev-bind / / --tmpfs /opt --ro-bind "$bin" /opt/rc --tmpfs /root --setenv HOME /root \
		--die-with-parent --chdir / "$@"
}

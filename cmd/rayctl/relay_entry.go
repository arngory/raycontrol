package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/deploy"
	"github.com/arngory/raycontrol/internal/entryattest"
	perimeterv1 "github.com/arngory/raycontrol/internal/gen/raycontrol/perimeter/v1"
	"github.com/arngory/raycontrol/internal/memlimit"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/nodeupdate"
	"github.com/arngory/raycontrol/internal/perimeter"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/relayentry"
	"github.com/arngory/raycontrol/internal/relayprobe"
	"github.com/arngory/raycontrol/internal/statuslist"
)

const (
	// entryHold is how long a certificate taken off in a planned rotation
	// stays published (relay-entry-v1 §4.2): a subscription's life.
	entryHold = 72 * time.Hour
	// entryTakenIn is how long a planned rotation waits for the exit to
	// take the new certificate; entryStale is when rayd relay's word of
	// the entry (written every 30 seconds) is old.
	entryTakenIn = 90 * time.Second
	entryStale   = 2 * time.Minute
	// The entry's own port is drawn from here (§4.1).
	entryPortFrom, entryPortTo = 10000, 59999
	// maxEntryState bounds rayd relay's state file as root reads it, and
	// an entry's key file.
	maxEntryState = 64 << 10
)

// The files of root's directory (deploy.RelayEntryDir): the settings, and
// each certificate with its key in one PEM file.
const (
	entryConfFile = "entry.json"
	entryCurrent  = "current.pem"
	entrySpare    = "spare.pem"
	entryNext     = "next.pem"
)

// entryHost is the relay's entry on this host with the host's operations
// given, so that a test can follow them.
type entryHost struct {
	dir    string // deploy.RelayEntryDir
	state  string // deploy.RelayEntryState, rayd relay's
	attest string // deploy.RelayEntryAttest, rayd relay's
	now    func() time.Time
	out    io.Writer
	every  time.Duration // between looks at the state file
	limit  time.Duration // for the exit to take a certificate

	// here says why this host is no relay; there, whether anything of an
	// entry is on it (its units, its data).
	here  func() error
	there func() bool
	// relay is this relay as it runs, or why it is none.
	relay func() (entryRelay, error)
	// off tells the exit the entry is off here, and which certificates it
	// drops the sets of.
	off func(context.Context, node.RelayBundle, []relayentry.Digest) error
	// addrs and resolvers are the host's.
	addrs     func() ([]netip.Prefix, error)
	resolvers func() ([]netip.Addr, error)
	portFree  func(uint16) bool
	// check says what keeps the units from being put in, before any change;
	// install puts them in and starts them; remove takes them out.
	check   func() error
	install func(entryRelay, uint16) error
	remove  func() error
	restart func(units ...string) error
	settle  func(context.Context) error
	// drift says whether the entry's unit is another than install would
	// write now (the host's resolvers changed).
	drift func() bool
}

// entryRelay is the relay under the entry.
type entryRelay struct {
	bundle node.RelayBundle
	snap   *perimeterv1.Snapshot
}

// relayEntry is rayctl relay entry (relay-entry-v1 §17.1), root's on the
// relay host itself; it asks no API.
func (c *cli) relayEntry(ctx context.Context, args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	e := entryHere()
	if len(args) == 0 {
		return e.show(c.json)
	}
	// Under the relay's install lock: an install or an update writes the
	// same units.
	l, err := takeInstallLock(relayInstallLock)
	if err != nil {
		return err
	}
	defer l.Close()
	return e.run(ctx, args)
}

func (e entryHost) run(ctx context.Context, args []string) error {
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("relay entry "+sub, flag.ContinueOnError)
	parse := func(n int) error {
		if fs.Parse(rest) != nil || fs.NArg() != n {
			return errUsage
		}
		return nil
	}
	switch sub {
	case "on":
		port := fs.Uint("port", 0, "the entry's port, TCP and UDP (default: the one it has, or a free one at random)")
		addr := fs.String("public-addr", "", "the relay's public IPv4 address, when it is not on its interfaces (a NAT)")
		spare := fs.String("spare", "", "a spare exported before the host was installed anew: the entry's first certificate")
		if err := parse(0); err != nil {
			return err
		}
		if *port > 65535 {
			return errors.New("-port is 1-65535")
		}
		return e.on(ctx, uint16(*port), *addr, *spare)
	case "off":
		if err := parse(0); err != nil {
			return err
		}
		return e.turnOff(ctx)
	case "rotate-key":
		now := fs.Bool("now", false, "the key leaked: serve the spare at once, take the leaked one back")
		if err := parse(0); err != nil {
			return err
		}
		if *now {
			return e.rotateNow(ctx)
		}
		return e.rotate(ctx)
	case "spare":
		if len(rest) == 0 || rest[0] != "export" {
			return errUsage
		}
		rest = rest[1:]
		out := fs.String("o", "", "write the spare to this new file (0600)")
		if err := parse(0); err != nil || *out == "" {
			return errUsage
		}
		return e.exportSpare(*out)
	case "boot-key":
		if len(rest) < 2 {
			return errUsage
		}
		verb, sum := rest[0], rest[1]
		rest = rest[2:]
		name := fs.String("name", "", "what the key is, for the list")
		if err := parse(0); err != nil || verb != "add" && (verb != "remove" || *name != "") {
			return errUsage
		}
		return e.bootKey(ctx, verb == "add", sum, *name)
	case "patch-age":
		if err := parse(1); err != nil {
			return err
		}
		n, err := strconv.Atoi(fs.Arg(0))
		if err != nil || n < 1 || n > relayentry.MaxPatchAge {
			return fmt.Errorf("patch-age is 1-%d months", relayentry.MaxPatchAge)
		}
		return e.change(ctx, func(c *relayentry.Conf) error { c.PatchAge = n; return nil }, deploy.RelayEntrySockUnit)
	case "status-list":
		if len(rest) == 0 || rest[0] != "import" {
			return errUsage
		}
		rest = rest[1:]
		if err := parse(1); err != nil {
			return err
		}
		return e.importList(ctx, fs.Arg(0))
	}
	return errUsage
}

func (e entryHost) file(name string) string { return filepath.Join(e.dir, name) }

// conf reads root's settings; none is an entry that is off (nil).
func (e entryHost) conf() (*relayentry.Conf, error) {
	c, err := relayentry.ReadConf(e.file(entryConfFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil //nolint:nilnil // no settings: off
	}
	if err != nil {
		return nil, fmt.Errorf("root's settings of the entry: %w (rayctl relay entry off, then on, makes new ones)", err)
	}
	return c, nil
}

// running is conf of an entry that is on, its key files as the settings
// have them.
func (e entryHost) running() (*relayentry.Conf, error) {
	c, err := e.conf()
	if err != nil {
		return nil, err
	}
	if c == nil || !c.On {
		return nil, errors.New("the entry is off here: rayctl relay entry on")
	}
	return c, e.settleKeys(c)
}

// readPair reads a certificate with its key from one PEM file and checks
// them.
func readPair(path string) (pair, der []byte, err error) {
	b, err := readRegularMax(path, maxEntryState)
	if err != nil {
		return nil, nil, err
	}
	p, err := tls.X509KeyPair(b, b)
	if err == nil {
		err = relayentry.CheckCertificate(p.Leaf)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s is no certificate of an entry's with its key: %w", path, err)
	}
	return b, p.Certificate[0], nil
}

// settleKeys makes the key files what c says: its first certificate in
// current.pem, the spare and the next one in theirs, nothing else. c is
// written first and is the truth: a command cut short between the two is
// finished here by the next one. Each file is written from one that stays
// until the writes after it, so no key is lost on the way.
func (e entryHost) settleKeys(c *relayentry.Conf) error {
	names := []string{entryCurrent, entrySpare, entryNext}
	have := map[relayentry.Digest][]byte{}
	at := map[string]relayentry.Digest{}
	for _, name := range names {
		b, der, err := readPair(e.file(name))
		if err != nil {
			continue // missing or not one: only what c needs matters
		}
		at[name] = relayentry.CertDigest(der)
		have[at[name]] = b
	}
	n := 0
	for _, crt := range c.Certs {
		if crt.Until != 0 {
			continue // taken off: its key is gone
		}
		d := relayentry.CertDigest(crt.DER)
		b, ok := have[d]
		if !ok {
			return fmt.Errorf("the key of the entry's certificate %s is not in %s: rayctl relay entry off, then on, makes new ones", short(d), e.dir)
		}
		if at[names[n]] != d {
			if err := relayentry.WriteFile(e.file(names[n]), b, 0o600); err != nil {
				return err
			}
		}
		n++
	}
	for _, name := range names[n:] {
		if err := os.Remove(e.file(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// save writes the settings, then the key files after them.
func (e entryHost) save(c *relayentry.Conf) error {
	if err := relayentry.WriteConf(e.file(entryConfFile), c); err != nil {
		return err
	}
	return e.settleKeys(c)
}

// newPair makes a certificate with its key in the file of that name.
func (e entryHost) newPair(name string, addr netip.Addr) (relayentry.ConfCert, error) {
	chain, key, err := relayentry.NewCertificate(addr, e.now())
	if err != nil {
		return relayentry.ConfCert{}, err
	}
	if err := relayentry.WriteFile(e.file(name), slices.Concat(chain, key), 0o600); err != nil {
		return relayentry.ConfCert{}, err
	}
	_, der, err := readPair(e.file(name))
	return relayentry.ConfCert{DER: der}, err
}

// publicAddr is the relay's address by root's word or its interfaces.
func (e entryHost) publicAddr(named string) (netip.Addr, error) {
	var ifaces []netip.Prefix
	if named == "" {
		var err error
		if ifaces, err = e.addrs(); err != nil {
			return netip.Addr{}, err
		}
	}
	return relayentry.PublicAddr(named, ifaces)
}

// on turns the entry on (§17.1): every check before the first change. On
// one that is on already it checks again and puts the units in as they
// are now, with the keys it has.
func (e entryHost) on(ctx context.Context, port uint16, named, spare string) error {
	c, err := e.conf()
	if err != nil {
		return err
	}
	first := c == nil || !c.On
	if c == nil {
		c = &relayentry.Conf{}
	}
	if !first && spare != "" {
		return errors.New("-spare is for an entry that is off: this one has its certificates (rayctl relay entry rotate-key)")
	}
	r, err := e.relay()
	if err != nil {
		return err
	}
	if named != "" {
		c.PublicAddr = named
	}
	addr, err := e.publicAddr(c.PublicAddr)
	if err != nil {
		return err
	}
	resolvers, err := e.resolvers()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(resolvers, entryReaches) {
		return fmt.Errorf("%s names no nameserver the entry can reach: it goes out under its own user, to systemd-resolved's stub or a "+
			"server off this host", deploy.ResolvConf)
	}
	switch {
	case port == 0 && !first:
		port = c.Port
	case port == 0:
		if port, err = e.drawPort(r); err != nil {
			return err
		}
	}
	if why := entryPortTaken(port, r); why != "" {
		return fmt.Errorf("port %d: %s", port, why)
	}
	if port != c.Port && !e.portFree(port) {
		return fmt.Errorf("port %d is taken on this host (TCP or UDP)", port)
	}
	if err := e.check(); err != nil {
		return err
	}
	var given []byte
	if spare != "" {
		var der []byte
		if given, der, err = readPair(spare); err != nil {
			return err
		}
		if slices.Contains(c.Revoked, relayentry.CertDigest(der)) {
			return fmt.Errorf("%s: this key was taken back here as leaked (rotate-key -now)", spare)
		}
	}
	if first {
		// The exit knows the entry's reports; and an entry it still has
		// from before this host was installed anew is over.
		if err := e.off(ctx, r.bundle, c.Revoked); err != nil {
			if connect.CodeOf(err) == connect.CodeUnimplemented {
				return errors.New("the exit does not know a relay's entry: update it to v0.37.6 or newer first (rayctl update, on the exit)")
			}
			return fmt.Errorf("the exit does not answer the relay: %w", err)
		}
	}
	if own := r.snap.GetOwnAddrs(); len(own) > 0 && !slices.Contains(own, addr.String()) {
		fmt.Fprintf(e.out, "warning: the exit has other addresses for this relay (%s), not %s: clients go to the exit's (rayctl relay list there)\n",
			strings.Join(own, ", "), addr)
	}

	// From here on this host changes; an entry that does not come up the
	// first time is taken off again.
	c.On, c.Port = true, port
	err = func() error {
		if first {
			if err := os.MkdirAll(e.dir, 0o700); err != nil {
				return err
			}
			cur, err := e.firstPair(addr, given)
			if err != nil {
				return err
			}
			sp, err := e.newPair(entrySpare, addr)
			if err != nil {
				return err
			}
			c.Certs = []relayentry.ConfCert{cur, sp}
		}
		if err := e.save(c); err != nil {
			return err
		}
		if err := e.install(r, port); err != nil {
			return err
		}
		return e.settle(ctx)
	}()
	if err != nil {
		if first {
			if oerr := e.takeOut(c.Revoked); oerr != nil {
				return fmt.Errorf("the entry did not come up: %w; taking it off again: %w (rayctl relay entry off)", err, oerr)
			}
			// rayd relay may have told the exit of it by now.
			if oerr := e.off(context.WithoutCancel(ctx), r.bundle, withCerts(c)); oerr != nil {
				e.notTold(oerr)
			}
			return fmt.Errorf("the entry did not come up and is off again: %w", err)
		}
		return fmt.Errorf("the entry did not come up: %w (rayctl relay entry off takes it off)", err)
	}
	fmt.Fprintf(e.out, "entry on: port %d (TCP and UDP). Open it in the provider's firewall; SPA closes it until the knock.\n"+
		"The exit's admin turns it on too: rayctl relay set -entry on %s. Attested inside-only apps go out whole;\n"+
		"other clients reach only this country's addresses and the signed inside-only lists.\n", port, r.bundle.Name)
	if first {
		fmt.Fprintln(e.out, "Keep a copy of the spare key off this host, for the day it is installed anew: rayctl relay entry spare export -o FILE")
	}
	return nil
}

// firstPair is the entry's first certificate: the spare of before, or new.
func (e entryHost) firstPair(addr netip.Addr, given []byte) (relayentry.ConfCert, error) {
	if given == nil {
		return e.newPair(entryCurrent, addr)
	}
	if err := relayentry.WriteFile(e.file(entryCurrent), given, 0o600); err != nil {
		return relayentry.ConfCert{}, err
	}
	_, der, err := readPair(e.file(entryCurrent))
	return relayentry.ConfCert{DER: der}, err
}

// entryReaches: a resolver the entry's unit and the relay's table let it
// ask: not one of this host's own but systemd-resolved's stub.
func entryReaches(a netip.Addr) bool {
	return !a.IsLoopback() && !a.IsUnspecified() || a == netip.MustParseAddr("127.0.0.53") || a == netip.MustParseAddr("127.0.0.54")
}

// entryPortTaken says why the entry cannot have the port on this relay
// (§4.1), or "": what the relay forwards, its own services, its SPA range.
func entryPortTaken(port uint16, r entryRelay) string {
	if provision.RelayEntryPortTaken(port) {
		return "the relay forwards 443 and 80 to the exit"
	}
	for _, p := range perimeter.Forwarded(r.snap.GetServices()) {
		if p.Num == port {
			return "the relay forwards it to the exit"
		}
	}
	for _, s := range r.snap.GetServices() {
		if !s.Local || s.Id == uint32(provision.RelayEntrySvc) {
			continue
		}
		for _, p := range s.Ports {
			if p.Port == uint32(port) {
				return "the relay's SSH or its probe endpoint has it"
			}
		}
	}
	if r.bundle.Probe != nil && r.bundle.Probe.Port == port {
		return "the relay's probe endpoint has it"
	}
	if base, n := r.snap.GetSpa().GetPortBase(), r.snap.GetSpa().GetPortRange(); uint32(port) >= base && uint32(port)-base < n {
		return "it is in the relay's SPA range"
	}
	return ""
}

// drawPort draws a free port for the entry.
func (e entryHost) drawPort(r entryRelay) (uint16, error) {
	for range 200 {
		n, err := rand.Int(rand.Reader, big.NewInt(entryPortTo-entryPortFrom+1))
		if err != nil {
			return 0, err
		}
		port := uint16(n.Int64() + entryPortFrom) //nolint:gosec // G115: 10000-59999
		if entryPortTaken(port, r) == "" && e.portFree(port) {
			return port, nil
		}
	}
	return 0, errors.New("no free port found: name one with -port")
}

// turnOff takes the entry off this host with its keys. It goes on from
// wherever an earlier one stopped.
func (e entryHost) turnOff(ctx context.Context) error {
	if err := e.here(); err != nil {
		return err
	}
	// Settings that do not read keep nobody from turning the entry off.
	c, err := e.conf()
	if err != nil {
		fmt.Fprintf(e.out, "warning: %v; the keys taken back as leaked are forgotten with them: use no spare exported before now\n", err)
	}
	if c == nil {
		c = &relayentry.Conf{}
	}
	if err != nil || c.On || len(c.Certs) > 0 || e.there() {
		if err := e.takeOut(c.Revoked); err != nil {
			return err
		}
		fmt.Fprintln(e.out, "entry off: its units, keys and lists are gone from this host")
	} else {
		fmt.Fprintln(e.out, "the entry is off here already")
	}
	r, err := e.relay()
	if err == nil {
		err = e.off(ctx, r.bundle, withCerts(c))
	}
	if err != nil {
		e.notTold(err)
	}
	return nil
}

func (e entryHost) notTold(err error) {
	fmt.Fprintf(e.out, "warning: the exit was not told (%v): it shows the entry silent in 10 minutes; rayctl relay set -entry off there closes its port\n", err)
}

// withCerts are the certificates whose sets the exit is to drop when the
// entry goes off: the ones taken back, and all c has, whose keys go; one
// of them may be why it goes off.
func withCerts(c *relayentry.Conf) []relayentry.Digest {
	out := slices.Clone(c.Revoked)
	for _, x := range c.Certs {
		out = append(out, relayentry.CertDigest(x.DER))
	}
	return out
}

// takeOut takes the entry's units and keys off this host.
func (e entryHost) takeOut(leaked []relayentry.Digest) error {
	if err := e.remove(); err != nil {
		return err
	}
	if len(leaked) == 0 {
		return os.RemoveAll(e.dir)
	}
	return e.settingsOff(leaked)
}

// settingsOff leaves root's directory with settings that are off and
// nothing else. The certificates taken back as leaked stay in them: an
// exported key among them must not come back (on -spare). The settings
// are replaced before the keys go, so no power cut loses the list.
func (e entryHost) settingsOff(leaked []relayentry.Digest) error {
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return err
	}
	if err := relayentry.WriteConf(e.file(entryConfFile), &relayentry.Conf{Revoked: leaked}); err != nil {
		return err
	}
	files, err := os.ReadDir(e.dir)
	for _, f := range files {
		if f.Name() != entryConfFile { // a key's temporary file of a cut too
			err = errors.Join(err, os.Remove(e.file(f.Name())))
		}
	}
	return err
}

// isOn: root has the entry on, by settings that read.
func (e entryHost) isOn() bool {
	c, err := e.conf()
	return err == nil && c != nil && c.On
}

// offForRestore makes the settings say off, for a relay put back (rayctl
// update -rollback) on which the entry cannot run: its rayd relay may be
// one of a unit with -entry-conf, which needs a file to read. left are
// the entry's data.
func (e entryHost) offForRestore(left []string) error {
	var leaked []relayentry.Digest
	if c, err := e.conf(); err == nil && c != nil {
		leaked = c.Revoked
	}
	err := e.settingsOff(leaked)
	for _, d := range left {
		err = errors.Join(err, os.RemoveAll(d))
	}
	return err
}

// lastRevoked bounds a list of certificates taken back to the last ones.
func lastRevoked(d []relayentry.Digest) []relayentry.Digest {
	return d[max(0, len(d)-relayentry.MaxRevoked):]
}

// prune drops the certificates taken off whose time is over.
func (e entryHost) prune(c *relayentry.Conf) {
	c.Certs = slices.DeleteFunc(c.Certs, func(x relayentry.ConfCert) bool { return x.Until != 0 && x.Until <= e.now().Unix() })
}

// rotate changes the key as planned (§4.2): the new spare is published
// first, and only once the exit has taken it does the entry go over to
// the old spare, which clients have had all along.
func (e entryHost) rotate(ctx context.Context) error {
	c, err := e.running()
	if err != nil {
		return err
	}
	e.prune(c)
	for _, x := range c.Certs {
		if x.Until != 0 {
			return fmt.Errorf("the key was changed less than %d hours ago: the one before is published until %s, for clients with an older "+
				"subscription; again after that (a leaked key: rotate-key -now)", int(entryHold.Hours()), time.Unix(x.Until, 0).UTC().Format(time.RFC3339))
		}
	}
	if len(c.Certs) < 3 {
		addr, err := e.publicAddr(c.PublicAddr)
		if err != nil {
			return err
		}
		next, err := e.newPair(entryNext, addr)
		if err != nil {
			return err
		}
		c.Certs = append(c.Certs, next)
		if err := e.save(c); err != nil {
			return err
		}
	}
	// Also when an earlier try published it: rayd relay may not have run
	// with it.
	since := e.now()
	if err := e.restart(deploy.RelayProbeUnit); err != nil {
		return err
	}
	fmt.Fprintln(e.out, "the new spare is published; waiting for the exit to take it")
	if err := e.waitTaken(ctx, c, since); err != nil {
		return fmt.Errorf("%w: the entry goes on with the key it has; rotate-key again goes on from here", err)
	}
	old := c.Certs[0]
	old.Until = e.now().Add(entryHold).Unix()
	c.Certs = []relayentry.ConfCert{c.Certs[1], c.Certs[2], old}
	if err := e.save(c); err != nil {
		return err
	}
	if err := e.restart(deploy.RelayEntryUnit, deploy.RelayProbeUnit); err != nil {
		return err
	}
	if err := e.settle(ctx); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "key changed: the entry serves the spare of before (%s), a new spare is published (%s).\n"+
		"The old certificate stays published until %s. An exported spare is the current key now: export the new one.\n",
		short(relayentry.CertDigest(c.Certs[0].DER)), short(relayentry.CertDigest(c.Certs[1].DER)), time.Unix(old.Until, 0).UTC().Format(time.RFC3339))
	return nil
}

// waitTaken waits until the exit's current set holds every certificate c
// publishes, by rayd relay's word written after since.
func (e entryHost) waitTaken(ctx context.Context, c *relayentry.Conf, since time.Time) error {
	deadline := time.Now().Add(e.limit)
	why := "rayd relay has said nothing"
	for {
		if st, err := e.readState(); err == nil && st.At >= since.Unix() {
			missing := slices.ContainsFunc(c.Published(e.now()), func(der []byte) bool { return !slices.Contains(st.Taken, relayentry.CertDigest(der)) })
			switch {
			case !missing:
				return nil
			case st.ExitOld:
				return errors.New("the exit does not know the entry (older than v0.37.6)")
			}
			why = "the entry is " + stateText(st)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the exit has not taken the new certificate in %v (%s)", e.limit, why)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(e.every):
		}
	}
}

// rotateNow changes a leaked key (§4.2): the spare is served at once, the
// leaked certificate taken back at the exit and the helper, a new spare
// published after.
func (e entryHost) rotateNow(ctx context.Context) error {
	c, err := e.conf()
	if err != nil {
		return err
	}
	// The key in current.pem is taken back already: an earlier -now was
	// cut short before the key files. It is finished, not done again: the
	// spare of now, which clients have, must not be taken back too.
	var cut *relayentry.Digest
	if _, der, err := readPair(e.file(entryCurrent)); err == nil && c != nil {
		if d := relayentry.CertDigest(der); slices.Contains(c.Revoked, d) {
			cut = &d
		}
	}
	if c, err = e.running(); err != nil {
		return err
	}
	if cut != nil {
		return e.changedNow(ctx, c, *cut)
	}
	e.prune(c)
	// One taken off not long ago too: root may not know which of the two
	// leaked, and it serves nobody.
	leaked := []relayentry.Digest{relayentry.CertDigest(c.Certs[0].DER)}
	var live []relayentry.ConfCert
	for _, x := range c.Certs[1:] {
		if x.Until == 0 {
			live = append(live, x)
		} else {
			leaked = append(leaked, relayentry.CertDigest(x.DER))
		}
	}
	if len(live) == 0 {
		return errors.New("the entry has no spare: rayctl relay entry off, then on, makes new keys")
	}
	if len(live) == 1 {
		addr, err := e.publicAddr(c.PublicAddr)
		if err != nil {
			return err
		}
		next, err := e.newPair(entryNext, addr)
		if err != nil {
			return err
		}
		live = append(live, next)
	}
	c.Certs, c.Revoked = live, lastRevoked(slices.Concat(c.Revoked, leaked))
	if err := e.save(c); err != nil {
		return err
	}
	return e.changedNow(ctx, c, leaked[0])
}

// changedNow ends rotateNow: the settings and the key files are as they
// should be, and what runs takes them.
func (e entryHost) changedNow(ctx context.Context, c *relayentry.Conf, leaked relayentry.Digest) error {
	// The entry first: from here on the leaked key serves nobody. The
	// helper reads what is taken back from root's file, the exit heard or
	// not; its sessions from before end with it.
	if err := e.restart(deploy.RelayEntryUnit, deploy.RelayEntrySockUnit, deploy.RelayProbeUnit); err != nil {
		return err
	}
	if err := e.settle(ctx); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "key changed: the entry serves the spare (%s); the leaked certificate (%s) is taken back at the exit, and one taken off before it.\n"+
		"Clients trust it until they fetch a new subscription, 72 hours at most. An exported spare is the current key now: export the new one.\n",
		short(relayentry.CertDigest(c.Certs[0].DER)), short(leaked))
	return nil
}

// exportSpare writes the spare with its key to a new file.
func (e entryHost) exportSpare(out string) error {
	if _, err := e.running(); err != nil {
		return err
	}
	b, _, err := readPair(e.file(entrySpare))
	if err != nil {
		return err
	}
	f, err := createNew(out)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(out)
		return err
	}
	fmt.Fprintf(e.out, "wrote %s: the spare certificate with its private key, a secret. Take it off this host; after a new install:\n"+
		"rayctl relay entry on -spare FILE\n", out)
	return nil
}

// change edits the settings of an entry that is on and restarts what
// reads them.
func (e entryHost) change(ctx context.Context, f func(*relayentry.Conf) error, units ...string) error {
	c, err := e.running()
	if err != nil {
		return err
	}
	e.prune(c)
	if err := f(c); err != nil {
		return err
	}
	if err := e.save(c); err != nil {
		return err
	}
	if err := e.restart(units...); err != nil {
		return err
	}
	if err := e.settle(ctx); err != nil {
		return err
	}
	fmt.Fprintln(e.out, "done")
	return nil
}

func (e entryHost) bootKey(ctx context.Context, add bool, sum, name string) error {
	d, err := relayentry.ParseDigest(sum)
	if err != nil {
		return err
	}
	return e.change(ctx, func(c *relayentry.Conf) error {
		i := slices.IndexFunc(c.BootKeys, func(k relayentry.ConfBootKey) bool { return k.SHA256 == d })
		switch {
		case add && i >= 0:
			c.BootKeys[i].Name = name
		case add:
			c.BootKeys = append(c.BootKeys, relayentry.ConfBootKey{SHA256: d, Name: name})
		case i < 0:
			return errors.New("no such boot key here")
		default:
			c.BootKeys = slices.Delete(c.BootKeys, i, i+1)
		}
		return nil
	}, deploy.RelayEntrySockUnit)
}

// importList puts Google's revocation list from a file in use (§17.1),
// for a relay Google does not answer. Its time is the file's; one older
// than the list in use is refused.
func (e entryHost) importList(ctx context.Context, path string) error {
	if _, err := e.running(); err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // G304: the operator's file
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(f, attest.MaxRevocationList+1))
	if err != nil {
		return err
	}
	if _, err := attest.ParseRevocationList(bytes.NewReader(b)); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	at := fi.ModTime()
	if now := e.now(); at.After(now) {
		at = now
	}
	dst := filepath.Join(e.attest, statuslist.FileName)
	if have, err := os.Lstat(dst); err == nil && have.Mode().IsRegular() && have.ModTime().After(at) {
		return fmt.Errorf("%s is from %s, older than the list in use (%s)", path, at.UTC().Format(time.RFC3339), have.ModTime().UTC().Format(time.RFC3339))
	}
	tmp, err := stageOwned(dst, b, 0o640, at)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	sum := relayentry.Digest(sha256.Sum256(b))
	return e.change(ctx, func(c *relayentry.Conf) error { c.ListImported = &sum; return nil }, deploy.RelayProbeUnit)
}

// readState is rayd relay's last word of the entry. The file is rayd's:
// bounded, and its text made safe to print, in JSON too.
func (e entryHost) readState() (*relayentry.State, error) {
	b, err := readRegularMax(e.state, maxEntryState)
	if err != nil {
		return nil, err
	}
	st, err := relayentry.ParseState(b)
	if err != nil {
		return nil, err
	}
	for _, s := range []*string{&st.State, &st.Reason, &st.Country} {
		*s = nodeupdate.Printable(*s)
	}
	return st, nil
}

// stateText is a state in a word, its reason with it.
func stateText(st *relayentry.State) string {
	if st.Reason != "" {
		return st.State + " (" + st.Reason + ")"
	}
	return st.State
}

// line is the entry in one line, for rayctl update status on a relay; ""
// for one that is off.
func (e entryHost) line() string {
	c, err := e.conf()
	switch {
	case errors.Is(err, os.ErrPermission):
		return "" // root's
	case err != nil:
		return err.Error()
	case c == nil || !c.On:
		return ""
	}
	return e.word() + fmt.Sprintf(", port %d (rayctl relay entry)", c.Port)
}

// word is the entry's state as rayd relay last wrote it, or that it does
// not.
func (e entryHost) word() string {
	st, err := e.readState()
	switch {
	case err != nil:
		return "waiting (rayd relay has said nothing yet)"
	case e.now().Sub(time.Unix(st.At, 0)) > entryStale:
		return "unknown (rayd relay has said nothing since " + utc(st.At) + ": systemctl status " + deploy.RelayProbeUnit + ")"
	case st.ExitOld:
		return "waiting (the exit does not know a relay's entry: older than v0.37.6)"
	}
	return stateText(st)
}

func short(d relayentry.Digest) string { return d.String()[:16] }

func utc(unix int64) string { return time.Unix(unix, 0).UTC().Format(time.RFC3339) }

// listSource says where the revocation list in use came from and when.
func (e entryHost) listSource(c *relayentry.Conf) (source string, at time.Time) {
	path := filepath.Join(e.attest, statuslist.FileName)
	b, err := readRegularMax(path, attest.MaxRevocationList)
	if err != nil {
		return "none", time.Time{}
	}
	if fi, err := os.Lstat(path); err == nil {
		at = fi.ModTime()
	}
	if c.ListImported != nil && relayentry.Digest(sha256.Sum256(b)) == *c.ListImported {
		return "file", at
	}
	return "google", at
}

// show is rayctl relay entry with no more words: the entry's state.
func (e entryHost) show(asJSON bool) error {
	c, err := e.conf()
	if err != nil {
		return err
	}
	if c == nil || !c.On {
		if asJSON {
			fmt.Fprintln(e.out, `{"state":"off"}`)
			return nil
		}
		fmt.Fprintln(e.out, "entry off (rayctl relay entry on)")
		return nil
	}
	st, serr := e.readState()
	source, at := e.listSource(c)
	age := c.PatchAge
	if age == 0 {
		age = entryattest.DefaultPatchAge
	}
	if asJSON {
		m := map[string]any{"state": "unknown", "port": c.Port, "patch_age": age, "boot_keys": c.BootKeys, "revocation_list": source, "certificates": len(c.Published(e.now()))}
		if serr == nil {
			m["state"], m["last"] = st.State, st
		}
		if !at.IsZero() {
			m["revocation_list_at"] = at.Unix()
		}
		b, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintln(e.out, string(b))
		return nil
	}
	p := func(name, format string, args ...any) {
		fmt.Fprintf(e.out, "%-12s "+format+"\n", append([]any{name}, args...)...)
	}
	p("entry", "%s", e.word())
	p("port", "%d (TCP and UDP)", c.Port)
	if serr == nil {
		if st.Country != "" {
			p("country", "%s", st.Country)
		}
		if st.ListsVersion != 0 {
			p("lists", "%d, good until %s", st.ListsVersion, utc(st.TimestampExpires))
		}
		if st.ReportedAt != 0 {
			p("exit", "took the last report %s", utc(st.ReportedAt))
		}
	}
	if at.IsZero() {
		p("revocations", "no list of Google's yet (rayctl relay entry status-list import FILE when Google does not answer here)")
	} else {
		p("revocations", "%s, %s old", source, e.now().Sub(at).Round(time.Minute))
	}
	for i, x := range c.Certs {
		what := []string{"current", "spare", "new spare"}[min(i, 2)]
		if x.Until != 0 {
			if x.Until <= e.now().Unix() {
				continue
			}
			what = "taken off, published until " + utc(x.Until)
		}
		p("certificate", "%s %s", short(relayentry.CertDigest(x.DER)), what)
	}
	p("patch age", "%d months at most", age)
	if len(c.BootKeys) == 0 {
		p("boot keys", "none: phones with a system of their own key are not let through as attested")
	}
	for _, k := range c.BootKeys {
		p("boot key", "%s %s", k.SHA256, k.Name)
	}
	if e.drift() {
		fmt.Fprintln(e.out, "warning: the entry's unit is not what this host needs now (its resolvers changed?): rayctl relay entry on again")
	}
	return nil
}

// entryPlan is this relay's plan with the entry.
func entryPlan() (deploy.Plan, error) {
	res, err := hostResolvers()
	if err != nil {
		return deploy.Plan{}, err
	}
	p := deploy.RelayEntryPlan(deploy.DefaultBinaries, memlimit.Host(), deploy.EntryResolvers(res))
	return p, p.Check()
}

func hostResolvers() ([]netip.Addr, error) {
	b, err := os.ReadFile(deploy.ResolvConf)
	if err != nil {
		return nil, err
	}
	return perimeter.HostResolvers(b), nil
}

// relayPlanHere is the plan rayctl install -relay writes: with the entry
// when root has it on here, and its port. Settings that do not read leave
// it out with a warning: the relay goes on without its extra.
func relayPlanHere() (deploy.Plan, uint16) {
	base := deploy.RelayPlan(deploy.DefaultBinaries, memlimit.Host())
	c, err := entryHere().conf()
	if err == nil && (c == nil || !c.On) {
		return base, 0
	}
	if err == nil {
		var p deploy.Plan
		if p, err = entryPlan(); err == nil {
			return p, c.Port
		}
	}
	fmt.Fprintln(os.Stderr, "warning: the relay goes on without its entry:", err)
	return base, 0
}

// entryFiles are the plan's files that are there only with the entry.
func entryFiles() []string {
	base := map[string]bool{}
	for _, f := range deploy.RelayPlan(deploy.DefaultBinaries, 0).Files {
		base[f.Path] = true
	}
	var out []string
	for _, f := range deploy.RelayEntryPlan(deploy.DefaultBinaries, 0, nil).Files {
		if !base[f.Path] {
			out = append(out, f.Path)
		}
	}
	return out
}

// startEntry makes the entry's directories and starts its units with what
// is there now, rayd relay (which writes for them) first.
func startEntry(h *deploy.Host) error {
	if err := runApart("systemd-tmpfiles", "--create", deploy.RelayEntryTmpfiles); err != nil {
		return err
	}
	units := append([]string{deploy.RelayProbeUnit}, deploy.RelayEntryUnits...)
	for _, u := range units {
		if err := enableUnit(h, u, false); err != nil {
			return err
		}
	}
	return restartUnits(units...)
}

func restartUnits(units ...string) error {
	for _, u := range units {
		_ = runApart("systemctl", "reset-failed", u) // a start limit reached before
		if err := runApart("systemctl", "restart", u); err != nil {
			return err
		}
	}
	return nil
}

// entrySettled: the entry, its helper and rayd relay run, and none has
// restarted, a while after their start (RestartSec is 2 s).
func entrySettled(ctx context.Context) error {
	units := append([]string{deploy.RelayProbeUnit}, deploy.RelayEntryUnits...)
	return settleFor(ctx, 4*time.Second, func() error {
		for _, u := range units {
			st, err := unitState(u)()
			if err != nil || !running(st) || st["NRestarts"] != "0" {
				return fmt.Errorf("%s is %s/%s: journalctl -u %s says why", u, st["ActiveState"], st["SubState"], u)
			}
		}
		return nil
	})
}

// entryHere is the entry on this host.
func entryHere() entryHost {
	return entryHost{
		dir: deploy.RelayEntryDir, state: deploy.RelayEntryState, attest: deploy.RelayEntryAttest,
		now: time.Now, out: os.Stdout, every: time.Second, limit: entryTakenIn,
		here: func() error {
			if host, err := updateHost(deploy.DB, deploy.RelayBundle, relayUnitFile); host != relayHost {
				return errors.Join(errors.New("this host is no relay of raycontrol's"), err)
			}
			return nil
		},
		there: func() bool {
			return slices.ContainsFunc(slices.Concat(entryFiles(), deploy.RelayEntryLeft), func(p string) bool {
				_, err := os.Lstat(p)
				return err == nil
			})
		},
		relay: relayHere, off: reportOff, resolvers: hostResolvers, portFree: portFree,
		addrs: func() ([]netip.Prefix, error) {
			list, err := net.InterfaceAddrs()
			var out []netip.Prefix
			for _, a := range list {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					out = append(out, p)
				}
			}
			return out, err
		},
		check: func() error {
			p, err := entryPlan()
			if err != nil {
				return err
			}
			return deploy.NewHost(os.Stdout).CheckAccounts(p)
		},
		install: installEntry, remove: removeEntry, restart: restartUnits, settle: entrySettled,
		drift: func() bool {
			p, err := entryPlan()
			if err != nil {
				return true
			}
			for _, f := range p.Files {
				if b, err := os.ReadFile(f.Path); f.Path == deploy.UnitPath(deploy.RelayEntryUnit) && (err != nil || !bytes.Equal(b, f.Content)) {
					return true
				}
			}
			return false
		},
	}
}

// relayHere is this relay, checked to run as the entry needs it.
func relayHere() (entryRelay, error) {
	b, err := relayBundleAt(deploy.RelayBundle)
	if err != nil {
		return entryRelay{}, fmt.Errorf("this host is no relay of raycontrol's: %w", err)
	}
	for _, u := range []string{relayUnit, deploy.RelayProbeUnit} {
		if st, err := unitState(u)(); err != nil || !running(st) {
			return entryRelay{}, fmt.Errorf("%s is %s/%s: the entry runs only beside it (journalctl -u %s)", u, st["ActiveState"], st["SubState"], u)
		}
	}
	snap, err := readSnapshot(relaySnapshot)
	if err != nil {
		return entryRelay{}, fmt.Errorf("rayspa's perimeter: %w", err)
	}
	table, err := commandApart("nft", "list", "table", "inet", perimeter.Table).Output()
	if err != nil {
		return entryRelay{}, fmt.Errorf("the relay's table: %w", err)
	}
	for _, chain := range []string{"chain entry_egress", "chain entry_limit"} {
		if len(nftBlock(string(table), chain)) == 0 {
			return entryRelay{}, fmt.Errorf("rayspa's table has no %q: this rayspa is older than the entry (rayctl update)", chain)
		}
	}
	return entryRelay{bundle: b, snap: snap}, nil
}

// reportOff tells the exit the entry is off here (ReportEntry), as this
// relay; it drops the sets with a certificate of revoked at once.
func reportOff(ctx context.Context, b node.RelayBundle, revoked []relayentry.Digest) error {
	s, _, err := relayprobe.New(b, 0, nil)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	off := &perimeterv1.RelayEntryReport{State: "off", At: time.Now().Unix(), Revoked: relayentry.ReportRevoked(revoked)}
	_, err = s.Exit.ReportEntry(ctx, connect.NewRequest(&perimeterv1.ReportEntryRequest{Entry: off}))
	return err
}

// portFree: nothing on this host listens on the port, TCP or UDP.
func portFree(port uint16) bool {
	addr := ":" + strconv.Itoa(int(port))
	l, err := net.Listen("tcp", addr) //nolint:gosec // G102: the port tried on every address, closed at once
	if err != nil {
		return false
	}
	_ = l.Close()
	p, err := net.ListenPacket("udp", addr) //nolint:gosec // G102: as above
	if err != nil {
		return false
	}
	_ = p.Close()
	return true
}

// installEntry puts the entry's part of the relay's plan in and starts it.
func installEntry(r entryRelay, port uint16) error {
	h, err := journaledHost()
	if err != nil {
		return err
	}
	p, err := entryPlan()
	if err != nil {
		return err
	}
	if err := h.CheckAccounts(p); err != nil {
		return err
	}
	for _, u := range p.Users {
		if err := h.EnsureUser(u); err != nil {
			return err
		}
	}
	if err := writeRelayUnits(h, p); err != nil {
		return err
	}
	probe := uint16(0)
	if r.bundle.Probe != nil {
		probe = r.bundle.Probe.Port
	}
	h.ReservePorts(deploy.RelayPorts(r.snap.GetSpa().GetPortBase(), r.snap.GetSpa().GetPortRange(), probe, port))
	if err := startEntry(h); err != nil {
		return err
	}
	h.WarnRelayDropChains(0, port)
	return nil
}

// writeRelayUnits writes the plan's units and tmpfiles lines, not its
// sysctls, which the relay's install did.
func writeRelayUnits(h *deploy.Host, p deploy.Plan) error {
	for _, f := range p.Files {
		if strings.HasPrefix(f.Path, "/etc/sysctl.d/") || f.Path == deploy.UnitPath(relayUnit) {
			continue
		}
		if _, err := h.WriteFile(f); err != nil {
			return err
		}
	}
	return runApart("systemctl", "daemon-reload")
}

// removeEntry stops the entry and takes its units and files away; rayd
// relay goes on as on a relay without one. Its users stay for uninstall.
func removeEntry() error {
	h, err := journaledHost()
	if err != nil {
		return err
	}
	for _, u := range slices.Backward(deploy.RelayEntryUnits) {
		if unitLoaded(u) {
			if err := disableUnit(u, true); err != nil {
				return err
			}
		}
	}
	for _, f := range entryFiles() {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	base := deploy.RelayPlan(deploy.DefaultBinaries, memlimit.Host())
	if err := base.Check(); err != nil {
		return err
	}
	if err := writeRelayUnits(h, base); err != nil {
		return err
	}
	if err := restartUnits(deploy.RelayProbeUnit); err != nil {
		return err
	}
	for _, d := range deploy.RelayEntryLeft {
		if err := os.RemoveAll(d); err != nil {
			return err
		}
	}
	if b, err := relayBundleAt(deploy.RelayBundle); err == nil {
		if snap, err := readSnapshot(relaySnapshot); err == nil && b.Probe != nil {
			h.ReservePorts(deploy.RelayPorts(snap.GetSpa().GetPortBase(), snap.GetSpa().GetPortRange(), b.Probe.Port))
		}
	}
	return nil
}

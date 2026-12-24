package entryhelper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/naive"
)

// clientTimeout bounds one request to the helper: a local socket, so a
// helper that does not answer in it is down, and the proof's stream is
// reset.
const clientTimeout = 2 * time.Second

// Client is the entry's naive.Prover (relay-entry-v1 §9.3): it holds no
// key, and asks the helper for each nonce and each proof over the control
// socket, a connection a request. The helper's codes become the client's
// status bytes by §9.3's table.
type Client struct {
	Path    string        // the helper's control socket; UDP sockets too (ListenUDP)
	TCPPath string        // its TCP socket: request 3, the bytes after it (DialTCP)
	Timeout time.Duration // clientTimeout when 0
}

var _ naive.Prover = (*Client)(nil)

// roundTrip sends one request and reads its answer; nil on any failure.
func (c *Client) roundTrip(req []byte) []byte {
	d := c.Timeout
	if d <= 0 {
		d = clientTimeout
	}
	conn, err := net.DialTimeout("unixpacket", c.Path, d)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(d))
	if _, err := conn.Write(req); err != nil {
		return nil
	}
	buf := make([]byte, 1+NonceIDSize+NonceSize+1)
	n, err := conn.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// Nonce asks the helper for a nonce for user's proof; the reference is
// its nonce_id.
func (c *Client) Nonce(user int64) (nonce [32]byte, ref [16]byte, ok bool) {
	if user < 0 {
		return nonce, ref, false
	}
	a := c.roundTrip(AppendNonce(nil, uint64(user)))
	if len(a) != 1+NonceIDSize+NonceSize || a[0] != OK {
		return nonce, ref, false
	}
	copy(ref[:], a[1:1+NonceIDSize])
	copy(nonce[:], a[1+NonceIDSize:])
	return nonce, ref, true
}

// Prove hands the helper the raw proof, as it came, with the
// connection's session to extend; the helper checks it all.
func (c *Client) Prove(user int64, _ [32]byte, ref [16]byte, f attest.Frame, prev naive.Confirmation) (byte, naive.Confirmation, bool) {
	if user <= 0 {
		return attest.StatusUnknownKey, naive.Confirmation{}, true
	}
	req, err := AppendProof(nil, &Proof{User: uint64(user), Handle: prev.Handle, NonceID: ref, KeyID: f.KeyID, Sig: f.Sig})
	if err != nil {
		return attest.StatusBadFrame, naive.Confirmation{}, true
	}
	a := c.roundTrip(req)
	switch {
	case len(a) == 1+HandleSize && a[0] == OK:
		var conf naive.Confirmation
		conf.Key = f.KeyID
		copy(conf.Handle[:], a[1:])
		return attest.StatusOK, conf, true
	case len(a) != 1:
		return 0, naive.Confirmation{}, false
	}
	switch a[0] {
	case RefUnknownKey:
		return attest.StatusUnknownKey, naive.Confirmation{}, true
	case RefSignature, RefNonce:
		// A nonce not this connection's, or old: to the client the same
		// "signature does not hold" (§9.3's table).
		return attest.StatusBadSig, naive.Confirmation{}, true
	case RefFrame:
		return attest.StatusBadFrame, naive.Confirmation{}, true
	}
	return 0, naive.Confirmation{}, false
}

// Alive: a confirmation with a session stands at the entry; the helper,
// which ends sessions, refuses each new connection of one ended (request
// 3: 0x05), and the entry's own 9 minutes end it here.
func (c *Client) Alive(_ int64, conf naive.Confirmation) bool {
	return conf.Handle != [HandleSize]byte{}
}

// DialTCP opens an attested TCP connection to dest through the helper
// (§9.3, request 3), under conf's session: the helper dials it and carries
// the bytes; the entry holds only its end of the socket. The request asks
// for the dial's outcome (ack 1), so that naive's honest connect tells a
// refusal from a silence as at the node. A refusal is an error naive
// reads as the kernel's (refused, unreachable, a timeout, or denied: the
// policy, no session, a limit); no answer at all is naive.ErrNoHelper.
func (c *Client) DialTCP(ctx context.Context, conf naive.Confirmation, dest netip.AddrPort) (net.Conn, error) {
	if dest.Port() == 0 {
		// The helper takes it for a broken frame and closes unanswered, as
		// one that is away; asking again would not help.
		return nil, refusal(RefFrame)
	}
	// The dial's outcome may take the helper's DialTimeout.
	return c.connect(ctx, "unix", c.TCPPath, &Connect{Handle: conf.Handle, Ack: true, Dest: dest}, DialTimeout+clientTimeout)
}

// connect sends request 3 on a new connection to the helper and waits for
// its answer at most most; the caller's deadline, or its going away, ends
// the wait sooner.
func (c *Client) connect(ctx context.Context, network, path string, req *Connect, most time.Duration) (net.Conn, error) {
	var d net.Dialer
	wait := time.Now().Add(most)
	conn, err := d.DialContext(ctx, network, path)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, noHelper(err)
	}
	dl, theirs := ctx.Deadline()
	if theirs = theirs && dl.Before(wait); theirs {
		wait = dl
	}
	_ = conn.SetDeadline(wait)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	code, err := func() (byte, error) {
		if _, err := conn.Write(AppendConnect(nil, req)); err != nil {
			return 0, err
		}
		var b [1]byte
		_, err := conn.Read(b[:])
		return b[0], err
	}()
	if !stop() || err != nil || code != OK {
		_ = conn.Close()
		if err == nil && ctx.Err() == nil {
			return nil, refusal(code)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if theirs && errors.Is(err, os.ErrDeadlineExceeded) && !time.Now().Before(wait) {
			// The caller's deadline, on the socket a moment before ctx's
			// own timer says so.
			return nil, context.DeadlineExceeded
		}
		return nil, noHelper(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// noHelper is a request 3 the helper did not answer. The error under it is
// told and not wrapped: a socket nobody listens on is ECONNREFUSED too,
// and naive would take it for the destination's word.
func noHelper(err error) error {
	return fmt.Errorf("entry helper: %w: %v", naive.ErrNoHelper, err) //nolint:errorlint // see above
}

// refusal is a request 3's refusal as naive reads a dial's error.
func refusal(code byte) error {
	var e error
	switch code {
	case RefRefused:
		e = syscall.ECONNREFUSED
	case RefDialTimeout:
		e = os.ErrDeadlineExceeded
	case RefUnreachable:
		e = syscall.EHOSTUNREACH
	case RefNoSession:
		e = naive.ErrSessionEnded
	case RefLimit:
		e = naive.ErrSessionLimit
	default:
		// The policy (0x07), a frame (0x04): nothing the destination
		// said.
		e = syscall.EACCES
	}
	return fmt.Errorf("entry helper: refused 0x%02x: %w", code, e)
}

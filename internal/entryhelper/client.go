package entryhelper

import (
	"net"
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
	Path    string        // the helper's control socket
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

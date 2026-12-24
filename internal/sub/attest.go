package sub

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/arngory/raycontrol/internal/attest"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/store"
)

// The registration of app-attest-v1 on the subscription's port
// (spec/app-attest-v1.md §3.2, §3.4): a challenge, then the chain of the
// key the device made with it. The same Authorization as the
// subscription's; whatever does not authenticate, and everything while
// the mode is off, gets the subscription's plain 404.
const (
	AttestPath      = "/attest/v1/"
	attestChallenge = AttestPath + "challenge"
	attestRegister  = AttestPath + "register"
	// maxAttestBody bounds a registration's body (§3.4).
	maxAttestBody = 64 << 10
)

// SubPin is the pin of the subscription port's certificate in tlsCfg: the
// raw SHA-256 of its key, which a registration's challenge is bound to
// (binding(3, {sub.pin}), §3.3).
func SubPin(tlsCfg *tls.Config) ([32]byte, error) {
	if tlsCfg == nil || len(tlsCfg.Certificates) == 0 || len(tlsCfg.Certificates[0].Certificate) == 0 {
		return [32]byte{}, errors.New("no certificate")
	}
	c, err := x509.ParseCertificate(tlsCfg.Certificates[0].Certificate[0])
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(c.RawSubjectPublicKeyInfo), nil
}

// serveAttest answers /attest/v1/challenge and /attest/v1/register.
func (s *Server) serveAttest(w http.ResponseWriter, r *http.Request) {
	// Off: as if the paths were not there, before any look into the store.
	if s.Attest == nil || !s.Attest.Config().Enabled() || r.Method != http.MethodPost ||
		r.URL.Path != attestChallenge && r.URL.Path != attestRegister {
		http.NotFound(w, r)
		return
	}
	dev, userID, err := s.attestDevice(r)
	if err != nil {
		s.Log.Debug("attest: a request refused", "remote", r.RemoteAddr, "err", err)
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path == attestChallenge {
		value, expires, retry := s.Attest.Challenge(dev)
		if retry > 0 {
			tooMany(w, retry)
			return
		}
		writeJSON(w, map[string]any{"v": 1, "challenge": base64.RawURLEncoding.EncodeToString(value[:]), "expires": expires.Unix()})
		return
	}
	s.register(w, r, dev, userID)
}

// attestDevice authenticates a request as the subscription does: the
// device's ID and its user's number.
func (s *Server) attestDevice(r *http.Request) (string, int64, error) {
	now := s.clock()
	if !wellFormed(r, now) {
		return "", 0, errMalformed
	}
	dev, key, err := s.lookup(r.Context(), r.Header.Get(DeviceHeader))
	if err != nil {
		return "", 0, err
	}
	if !CheckAuth(r.Header.Get("Authorization"), key, now) {
		return "", 0, errors.New("auth")
	}
	u, err := s.Store.UserByName(r.Context(), dev.UserName)
	if err != nil {
		return "", 0, err
	}
	if !u.Live(now) {
		return "", 0, errors.New("user not active")
	}
	return dev.ID, u.ID, nil
}

type registerRequest struct {
	V     int      `json:"v"`
	Chain []string `json:"chain"`
}

// register checks a chain and keeps the key it attests (§3.4, §3.5): the
// verdict to the device, the reason of a refusal to it alone. The journal
// has the reason and the user's number, never the chain or the key.
func (s *Server) register(w http.ResponseWriter, r *http.Request, dev string, userID int64) {
	ctx := r.Context()
	challenge, ok, retry := s.Attest.TakeChallenge(dev)
	if retry > 0 {
		tooMany(w, retry)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAttestBody))
	var req registerRequest
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err != nil || req.V != 1 {
		http.Error(w, "not a registration", http.StatusBadRequest)
		return
	}
	chain := make([][]byte, 0, len(req.Chain))
	for _, c := range req.Chain {
		der, err := base64.RawURLEncoding.DecodeString(c)
		if err != nil {
			http.Error(w, "not a registration", http.StatusBadRequest)
			return
		}
		chain = append(chain, der)
	}
	var v *attest.Verdict
	var regContext []byte
	if !ok {
		err = &attest.Refusal{Reason: attest.ReasonChallenge, Detail: "no challenge outstanding"}
	} else {
		v, regContext, err = s.verifyChain(ctx, chain, challenge)
	}
	if reason, refused := attest.ReasonOf(err); refused {
		s.Attest.Refused(userID, reason)
		writeJSON(w, map[string]any{"v": 1, "verdict": "refused", "reason": string(reason)})
		return
	}
	if err != nil {
		s.Log.Error("attest: a registration not checked", "user", userID, "err", err)
		http.Error(w, "the node could not check it", http.StatusServiceUnavailable)
		return
	}
	k, err := s.Attest.RegisterChain(ctx, dev, v, chain, regContext)
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r) // revoked meanwhile
		return
	}
	if err != nil {
		s.Log.Error("attest: a registration not kept", "user", userID, "err", err)
		http.Error(w, "the node could not keep it", http.StatusServiceUnavailable)
		return
	}
	age, by := "unknown", "none"
	if !v.Created.IsZero() {
		if age, by = time.Since(v.Created).Round(time.Second).String(), "os"; v.CreatedTEE {
			by = "tee"
		}
	}
	// Only a line to look at (R4-58): Niko makes the key for this very
	// registration, so it is seconds old, by the phone's clock.
	s.Log.Info("attest: a key registered", "user", userID, "level", v.Level, "rkp", v.RKP, "key_age", age, "age_by", by)
	// The naive processes take the key with the apply this wakes.
	if s.Changed != nil {
		s.Changed()
	}
	writeJSON(w, map[string]any{"v": 1, "verdict": "ok", "level": string(v.Level), "rkp": v.RKP, "until": k.Until.Unix(),
		"key": base64.RawURLEncoding.EncodeToString(v.KeyID[:])})
}

// verifyChain is the check of §3.5 for this node: its node_id, the pin of
// this port. regContext is what a relay's entry checks the chain against
// (§7.2): the challenge, the node_id and the pin.
func (s *Server) verifyChain(ctx context.Context, chain [][]byte, challenge [32]byte) (v *attest.Verdict, regContext []byte, err error) {
	params, err := node.LoadParams(ctx, s.Store)
	if err != nil {
		return nil, nil, err
	}
	pin := s.subPin
	if pin == ([32]byte{}) {
		return nil, nil, errors.New("the port's pin is not known")
	}
	v, err = s.Attest.Verify(chain, challenge, params.NodeID, pin, s.attestRoots)
	regContext = make([]byte, 0, store.ContextSize)
	regContext = append(append(append(regContext, challenge[:]...), params.NodeID[:]...), pin[:]...)
	return v, regContext, err
}

func tooMany(w http.ResponseWriter, retry time.Duration) {
	w.Header().Set("Retry-After", strconv.FormatInt(int64((retry+time.Second-1)/time.Second), 10))
	http.Error(w, "too many for a day", http.StatusTooManyRequests)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

package api

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"

	"github.com/arngory/raycontrol/internal/cdncheck"
	"github.com/arngory/raycontrol/internal/cloudflare"
	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/node"
	"github.com/arngory/raycontrol/internal/provision"
	"github.com/arngory/raycontrol/internal/store"
	"github.com/arngory/raycontrol/internal/xhttpb"
)

// CDNKey shows or changes the keys a form B service takes from its CDN
// (docs/spec/xhttp-b-v1.md §14.4). Audited with the action, a showing too,
// as they are secrets; never with a key.
func (s *Server) CDNKey(ctx context.Context, req *connect.Request[nodev1.CDNKeyRequest]) (*connect.Response[nodev1.CDNKeyResponse], error) {
	m := req.Msg
	k, err := provision.CDNKeysOf(ctx, s.Store, m.Service)
	action := "service.cdn-key"
	switch m.Action {
	case "":
		result := "ok"
		if err != nil {
			result = "error: " + err.Error()
		}
		if aerr := s.Store.Audit(ctx, actorFrom(ctx), action, m.Service, result); aerr != nil && err == nil {
			err = aerr
		}
		if err != nil {
			return nil, toConnect(err)
		}
		return connect.NewResponse(cdnKeyPB(k)), nil
	case "new", "require", "off":
		action += "=" + m.Action
	default:
		// Not named in the audit: it is the caller's text.
		return nil, s.done(ctx, action, m.Service, fmt.Errorf("%w: a CDN key's action: new, require or off", store.ErrInvalid))
	}
	newest := ""
	if err == nil && m.Action == "require" && len(k.Keys) > 0 {
		// One that the CDN does not send would close the service to
		// everyone.
		if m.Force {
			action += " force"
		} else if newest = k.Keys[0]; newest != "" {
			err = s.cdnSends(ctx, m.Service)
		}
	}
	if err == nil {
		k, err = provision.ChangeCDNKey(ctx, s.Store, m.Service, m.Action, newest)
	}
	if err := s.done(ctx, action, m.Service, err); err != nil {
		return nil, err
	}
	return connect.NewResponse(cdnKeyPB(k)), nil
}

func cdnKeyPB(k provision.CDNKeys) *nodev1.CDNKeyResponse {
	return &nodev1.CDNKeyResponse{Header: xhttpb.KeyHeader, Keys: k.Keys, Required: k.Required}
}

// errCDNCheckRuns refuses a second check at once: each has the one token.
var errCDNCheckRuns = fmt.Errorf("%w: a check of a CDN runs already", store.ErrPrecondition)

// cdnSends says whether the CDN of a form B service sends its newest key.
func (s *Server) cdnSends(ctx context.Context, name string) error {
	r, err := s.checkCDN(ctx, name, func(o *cdncheck.Options) { o.KeyOnly = true })
	if err != nil {
		return err
	}
	if r.OK() && r.KeySeen == "ok" {
		return nil
	}
	why := "the header did not come"
	if r.KeySeen == "old" {
		why = "the CDN still sends the previous key"
	}
	for _, st := range r.Steps {
		if st.State == "failed" {
			why = st.Name + ": " + st.Detail
			break
		}
	}
	return fmt.Errorf("%w: a check through the CDN did not see the key: %s (-force: require it anyway)", store.ErrPrecondition, why)
}

// checkCDN has the node come to a form B service through its CDN (§14.5),
// with a token let in for the check alone.
func (s *Server) checkCDN(ctx context.Context, name string, with func(*cdncheck.Options)) (cdncheck.Report, error) {
	var none cdncheck.Report
	if !s.cdnMu.TryLock() {
		return none, errCDNCheckRuns
	}
	defer s.cdnMu.Unlock()
	svc, err := s.Store.ServiceByName(ctx, name)
	if err != nil {
		return none, err
	}
	if svc.Kind != provision.XHTTPCDN {
		return none, fmt.Errorf("%w: %s is %s, not %s", store.ErrInvalid, name, svc.Kind, provision.XHTTPCDN)
	}
	if !svc.Enabled {
		return none, fmt.Errorf("%w: %s is disabled", store.ErrPrecondition, name)
	}
	if s.awaitsApply(svc) {
		return none, fmt.Errorf("%w: %s waits for rayctl apply", store.ErrPrecondition, name)
	}
	c, err := provision.ParseCDN(svc)
	if err != nil {
		return none, err
	}
	keys, err := provision.CDNKeysOf(ctx, s.Store, name)
	if err != nil {
		return none, err
	}
	if why := s.cdnName(ctx, c); why != "" {
		return cdncheck.Report{Steps: []cdncheck.Step{{Name: "name", State: "failed", Detail: why}}}, nil
	}
	token, end, err := provision.StartCDNCheck(ctx, s.Store, name, time.Now())
	if err != nil {
		return none, err
	}
	defer func() {
		// Also when the caller is gone.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = end(ctx) // past its time it lets nobody in either
		s.notify()
	}()
	s.notify()
	o := cdncheck.Options{Host: c.Host, Port: c.Client(), Token: token, Key: len(keys.Keys) > 0, Timeout: time.Duration(c.Timeout) * time.Second}
	with(&o)
	run := s.CDNCheck
	if run == nil {
		run = cdncheck.Run
	}
	ctx, cancel := context.WithTimeout(ctx, provision.CDNCheckTime-time.Minute)
	defer cancel()
	return run(ctx, o), nil
}

// cdnName says what is wrong with where the service's name leads, "" for
// nothing: to the node itself the check would pass with no CDN on its way,
// as the perimeter lets the node reach its own ports.
func (s *Server) cdnName(ctx context.Context, c provision.CDNSettings) string {
	lookup := s.LookupHost
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	addrs, err := lookup(ctx, c.Host)
	if err != nil || len(addrs) == 0 {
		return c.Host + " does not resolve on this node"
	}
	mine, err := s.localAddrs()
	if err != nil {
		return "the node's own addresses could not be read"
	}
	if h, err := node.Host(ctx, s.Store); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			mine = append(mine, a.Unmap()) // behind NAT it is on no interface
		}
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.IsLoopback() || slices.Contains(mine, a) {
			return c.Host + " leads to this node itself, not to the CDN"
		}
		if c.CDN == provision.CDNCloudflare && !slices.ContainsFunc(cloudflare.Ranges, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return c.Host + " leads to an address that is not Cloudflare's: is its record proxied?"
		}
	}
	return ""
}

// CheckCDN is a check of a form B service's CDN from the node (§14.5).
func (s *Server) CheckCDN(ctx context.Context, req *connect.Request[nodev1.CheckCDNRequest]) (*connect.Response[nodev1.CheckCDNResponse], error) {
	r, err := s.checkCDN(ctx, req.Msg.Service, func(o *cdncheck.Options) { o.Measure = req.Msg.MeasureTimeout })
	result := "ok"
	if err != nil {
		result = "error: " + err.Error()
	} else if !r.OK() {
		result = "failed"
	}
	if aerr := s.Store.Audit(context.WithoutCancel(ctx), actorFrom(ctx), "service.cdn-check", req.Msg.Service, result); aerr != nil && err == nil {
		err = aerr
	}
	if err != nil {
		return nil, toConnect(err)
	}
	resp := &nodev1.CheckCDNResponse{Ok: r.OK()}
	for _, st := range r.Steps {
		resp.Steps = append(resp.Steps, &nodev1.CDNCheckStep{Name: st.Name, State: st.State, Detail: st.Detail})
	}
	return connect.NewResponse(resp), nil
}

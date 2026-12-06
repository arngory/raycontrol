package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"

	nodev1 "github.com/arngory/raycontrol/internal/gen/raycontrol/node/v1"
	"github.com/arngory/raycontrol/internal/rules"
)

func (s *Server) rulesMirror() *rules.Mirror {
	if s.Rules != nil {
		return s.Rules
	}
	return &rules.Mirror{Store: s.Store}
}

// GetRules reports the mirror of the signed lists (spec/rules-v1.md §8).
func (s *Server) GetRules(ctx context.Context, _ *connect.Request[nodev1.GetRulesRequest]) (*connect.Response[nodev1.GetRulesResponse], error) {
	m := s.rulesMirror()
	st := m.Status(ctx)
	resp := &nodev1.GetRulesResponse{Enabled: st.Enabled, Preset: st.Preset, Freshness: st.Freshness.String(), Error: st.Err,
		Alarms: st.Alarms, Checked: unixOf(st.Checked), Fetched: unixOf(st.Fetched)}
	enabled, err := rules.EnabledSets(ctx, s.Store)
	if err != nil {
		return nil, toConnect(err)
	}
	if man := st.Manifest; man != nil {
		resp.Version, resp.Sha256, resp.Issued = man.Version, st.SHA256, man.Issued
		for _, f := range man.Files {
			if f.Form != rules.FormSRS || f.Kind == rules.KindCDN {
				continue
			}
			resp.Sets = append(resp.Sets, &nodev1.RuleSet{Tag: f.Tag(), Kind: f.Kind, Country: f.Country, Size: f.Size,
				License: f.License, Enabled: slices.Contains(enabled, f.Tag())})
		}
	}
	if t := st.Timestamp; t != nil {
		resp.Signed, resp.Expires = t.Signed, t.Expires
	}
	for _, ss := range st.Sets {
		i := slices.IndexFunc(resp.Sets, func(r *nodev1.RuleSet) bool { return r.Tag == ss.Tag })
		if i < 0 {
			resp.Sets = append(resp.Sets, &nodev1.RuleSet{Tag: ss.Tag, Enabled: true, State: ss.State})
			continue
		}
		resp.Sets[i].State = ss.State
	}
	rs, err := rules.Rules(ctx, s.Store)
	if err != nil {
		return nil, toConnect(err)
	}
	resp.Enforce = enforcePB(ctx, m, rs, st)
	if resp.Own, err = ownPB(ctx, m); err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(resp), nil
}

func enforcePB(ctx context.Context, m *rules.Mirror, rs []rules.Rule, st rules.Status) []*nodev1.EnforceRule {
	var man *rules.Manifest
	if st.Enabled {
		man = st.Manifest
	}
	tags, _ := rules.EnabledSets(ctx, m.Store)
	own, _ := rules.OwnSets(ctx, m.Store)
	why := rules.NotPublished(man, tags, rules.OwnTags(own), rs)
	var out []*nodev1.EnforceRule
	for i, r := range rs {
		out = append(out, &nodev1.EnforceRule{Set: r.Set, Action: r.Action, NotPublished: why[i]})
	}
	return out
}

func ownPB(ctx context.Context, m *rules.Mirror) ([]*nodev1.OwnRuleSet, error) {
	infos, err := m.OwnInfos(ctx)
	if err != nil {
		return nil, err
	}
	var out []*nodev1.OwnRuleSet
	for _, o := range infos {
		out = append(out, &nodev1.OwnRuleSet{Tag: o.Tag, Size: o.Size, Lines: uint32(o.Lines), //nolint:gosec // G115: at most MaxOwnLines
			Sha256: o.SHA256, NotPublished: o.NotPublished})
	}
	return out, nil
}

// SetRulesMirror turns the mirror on, with room for it, or off; rayd's
// loop follows at once.
func (s *Server) SetRulesMirror(ctx context.Context, req *connect.Request[nodev1.SetRulesMirrorRequest]) (*connect.Response[nodev1.SetRulesMirrorResponse], error) {
	m := s.rulesMirror()
	target := "on"
	if !req.Msg.Enabled {
		rs, err := rules.Rules(ctx, s.Store)
		if err != nil {
			return nil, toConnect(err)
		}
		if len(rs) > 0 && !req.Msg.YesRules {
			var list []string
			for i, r := range rs {
				list = append(list, fmt.Sprintf("%d %s %s", i+1, r.Action, r.Set))
			}
			return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf(
				"off stops sending the administrator's rules to the devices: %s; confirm with yes_rules", strings.Join(list, ", ")))
		}
		target = "off"
		if len(rs) > 0 {
			target = fmt.Sprintf("off, %d rules no longer sent", len(rs))
		}
	}
	err := m.SetEnabled(ctx, req.Msg.Enabled)
	if err := s.done(ctx, "rules.mirror", target, err); err != nil {
		return nil, err
	}
	m.Kick()
	return connect.NewResponse(&nodev1.SetRulesMirrorResponse{}), nil
}

// SetRuleSets enables and disables sets; the loop fetches the new ones at
// once.
func (s *Server) SetRuleSets(ctx context.Context, req *connect.Request[nodev1.SetRuleSetsRequest]) (*connect.Response[nodev1.SetRuleSetsResponse], error) {
	m := s.rulesMirror()
	tags, err := m.SetSets(ctx, req.Msg.Enable, req.Msg.Disable)
	target := "enable " + joinTags(req.Msg.Enable) + " disable " + joinTags(req.Msg.Disable)
	if err := s.done(ctx, "rules.sets", target, err); err != nil {
		return nil, err
	}
	m.Kick()
	return connect.NewResponse(&nodev1.SetRuleSetsResponse{Enabled: tags}), nil
}

// maxAuditTags bounds the tags an audit target names: a request may hold a
// megabyte of them.
const maxAuditTags = 8

func joinTags(tags []string) string {
	if len(tags) == 0 {
		return "-"
	}
	n := min(len(tags), maxAuditTags)
	out := make([]string, n)
	for i, t := range tags[:n] {
		out[i] = rules.Short(t)
	}
	s := strings.Join(out, ",")
	if len(tags) > n {
		s += fmt.Sprintf(" +%d more", len(tags)-n)
	}
	return s
}

// SetRulesPreset sets the hint of a country preset (§5).
func (s *Server) SetRulesPreset(ctx context.Context, req *connect.Request[nodev1.SetRulesPresetRequest]) (*connect.Response[nodev1.SetRulesPresetResponse], error) {
	err := rules.SetPreset(ctx, s.Store, req.Msg.Preset)
	target := req.Msg.Preset
	if target == "" {
		target = "off"
	}
	if err := s.done(ctx, "rules.preset", target, err); err != nil {
		return nil, err
	}
	return connect.NewResponse(&nodev1.SetRulesPresetResponse{}), nil
}

// SetEnforce adds or removes an administrator's rule (§6, §8). A direct
// rule without yes_direct is FailedPrecondition, with what direct means.
func (s *Server) SetEnforce(ctx context.Context, req *connect.Request[nodev1.SetEnforceRequest]) (*connect.Response[nodev1.SetEnforceResponse], error) {
	m := s.rulesMirror()
	switch op := req.Msg.Op.(type) {
	case *nodev1.SetEnforceRequest_Add:
		a := op.Add
		r := rules.Rule{Set: a.GetSet(), Action: a.GetAction()}
		if r.Action == rules.ActionDirect && !a.GetYesDirect() {
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(rules.DirectWarning+" Confirm with -yes-direct (yes_direct)"))
		}
		_, err := m.AddRule(ctx, r, int(a.GetAt()), a.GetYesDirect())
		if err := s.done(ctx, "rules.enforce", "add "+rules.Short(r.Action)+" "+rules.Short(r.Set), err); err != nil {
			return nil, err
		}
	case *nodev1.SetEnforceRequest_Remove:
		r, err := rules.RemoveRule(ctx, s.Store, int(op.Remove))
		target := "remove " + r.Action + " " + r.Set
		if err != nil {
			target = "remove"
		}
		if err := s.done(ctx, "rules.enforce", target, err); err != nil {
			return nil, err
		}
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("add or remove"))
	}
	rs, err := rules.Rules(ctx, s.Store)
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&nodev1.SetEnforceResponse{Enforce: enforcePB(ctx, m, rs, m.Status(ctx))}), nil
}

// SetOwnRuleSet puts or removes a node's own set (§5, §8). The audit line
// names the tag, never the text.
func (s *Server) SetOwnRuleSet(ctx context.Context, req *connect.Request[nodev1.SetOwnRuleSetRequest]) (*connect.Response[nodev1.SetOwnRuleSetResponse], error) {
	m := s.rulesMirror()
	switch op := req.Msg.Op.(type) {
	case *nodev1.SetOwnRuleSetRequest_Add:
		tag := op.Add.GetTag()
		_, err := m.AddOwn(ctx, tag, op.Add.GetText())
		if err := s.done(ctx, "rules.own", "add "+auditTag(tag), err); err != nil {
			return nil, err
		}
	case *nodev1.SetOwnRuleSetRequest_Remove:
		err := rules.RemoveOwn(ctx, s.Store, op.Remove)
		if err := s.done(ctx, "rules.own", "remove "+auditTag(op.Remove), err); err != nil {
			return nil, err
		}
	default:
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("add or remove"))
	}
	own, err := ownPB(ctx, m)
	if err != nil {
		return nil, toConnect(err)
	}
	return connect.NewResponse(&nodev1.SetOwnRuleSetResponse{Own: own}), nil
}

// auditTag is a tag as the audit keeps it: a tag of an own set, or a short
// stand-in for what a caller sent that is not one, so that a request's
// bytes do not fill the log.
func auditTag(tag string) string {
	if rules.ValidOwnTag(tag) {
		return tag
	}
	return "(not a tag)"
}

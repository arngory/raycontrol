package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/arngory/raycontrol/internal/store"
)

// Actions of an administrator's rule (§6).
const (
	ActionBlock  = "block"
	ActionNode   = "node"
	ActionRelay  = "relay"
	ActionDirect = "direct"
)

// Fallbacks of a relay rule (§6.2): what a device does with the set's
// traffic while the relay's entry does not take it. None, refused, is the
// default and is stored and sent as "".
const (
	FallbackNone = "none"
	FallbackNode = "node"
)

// OwnPrefix starts the tag of a node's own set (§5).
const OwnPrefix = "own:"

// MaxRules bounds the administrator's rules (§6.1): with MaxSets and the
// own sets' bounds, the field never reaches the client's (TestFieldBound).
const MaxRules = 256

const settingEnforce = "rules_enforce"

// DirectWarning is what rayctl prints, and the API says without
// yes_direct, before a direct rule (§8).
const DirectWarning = "direct sends the set's traffic outside the tunnel, from the user's own address: " +
	"the sites in it see where the user is. Users see this rule locked in Niko."

// AdaptiveNote is what an adaptive relay rule means, said when one is
// added (§8).
const AdaptiveNote = "adaptive splits the app: what is on no inside-only list and not in the relay's country goes through the node, " +
	"so the app is seen from two countries at once. A device knows the inside-only sets your rules name and no others: " +
	"keep a rule on the country's whole set (<cc>-inside-only) too, below this one"

// ErrDirectUnconfirmed: a direct rule without its confirmation.
var ErrDirectUnconfirmed = errors.New(DirectWarning + " Confirm with -yes-direct")

// Rule is one of enforce[] (§5, §6), as it is stored and as the
// subscription carries it. Relay, relays[].id, Fallback and Adaptive go
// with ActionRelay only.
type Rule struct {
	Set      string `json:"set"`
	Action   string `json:"action"`
	Relay    string `json:"relay,omitempty"`
	Fallback string `json:"fallback,omitempty"`
	// Adaptive: what the relay's entry refuses and no inside-only set that
	// the rules name has goes through the node (§6.2), so the app is split;
	// false: the app goes one way whole.
	Adaptive bool `json:"adaptive,omitempty"`
	// Country goes with ActionRelay: in AddRule the relay's, in Published
	// the set's now. The two must be one (RelayElsewhere).
	Country string `json:"-"`
}

func (r Rule) String() string {
	s := r.Action + " " + r.Set
	if r.Action == ActionRelay {
		s += " via " + r.Relay
		if r.Fallback != "" {
			s += ", else " + r.Fallback
		}
		if r.Adaptive {
			s += ", adaptive"
		}
	}
	return s
}

// Rules are the administrator's rules, in order.
func Rules(ctx context.Context, st Settings) ([]Rule, error) {
	b, err := st.GetSetting(ctx, settingEnforce)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rs []Rule
	if err := json.Unmarshal(b, &rs); err != nil {
		return nil, fmt.Errorf("setting %s: %w", settingEnforce, err)
	}
	return rs, nil
}

func saveRules(ctx context.Context, st Settings, rs []Rule) error {
	if rs == nil {
		rs = []Rule{}
	}
	b, err := json.Marshal(rs)
	if err != nil {
		return err
	}
	return st.SetSetting(ctx, settingEnforce, b)
}

// AddRule puts a rule at position at (1-based; 0 or one past the end:
// last; further is refused),
// as rayctl rules enforce add does (§8): block, node and direct on a set of
// the accepted manifest's client form, never kind cdn, or on a node's own
// set; direct only with yesDirect; relay only on an inside-only set of the
// relay's country (§6.2). That the relay is there is the caller's to check.
func (m *Mirror) AddRule(ctx context.Context, r Rule, at int, yesDirect bool) ([]Rule, error) {
	if len(r.Set) > MaxTag+len(OwnPrefix) {
		return nil, fmt.Errorf("%w: a set's tag is at most %d bytes", store.ErrInvalid, MaxTag)
	}
	editMu.Lock()
	defer editMu.Unlock()
	switch r.Action {
	case ActionBlock, ActionNode:
	case ActionDirect:
		if !yesDirect {
			return nil, fmt.Errorf("%w: %w", store.ErrInvalid, ErrDirectUnconfirmed)
		}
	case ActionRelay:
		if r.Relay == "" {
			return nil, fmt.Errorf("%w: a relay rule names its relay (-relay NAME)", store.ErrInvalid)
		}
	default:
		return nil, fmt.Errorf("%w: action %q: want block, node, relay or direct", store.ErrInvalid, Short(r.Action))
	}
	if r.Action != ActionRelay && (r.Relay != "" || r.Fallback != "" || r.Adaptive) {
		return nil, fmt.Errorf("%w: a relay, a fallback and adaptive go with a relay rule only", store.ErrInvalid)
	}
	switch r.Fallback {
	case "", FallbackNode:
	case FallbackNone:
		r.Fallback = ""
	default:
		return nil, fmt.Errorf("%w: fallback %q: want none or node", store.ErrInvalid, Short(r.Fallback))
	}
	// Fresh from the store, not the index: under editMu the store is the
	// truth a change of the sets has just left.
	own, _, err := loadOwn(ctx, m.Store)
	if err != nil {
		return nil, err
	}
	man := m.Current()
	if reason := Blocked(man, OwnTags(own), r); reason != "" {
		return nil, fmt.Errorf("%w: %s: %s", store.ErrInvalid, r.Set, reason)
	}
	if r.Action == ActionRelay {
		if f, _ := man.Set(r.Set, FormSRS); f.Country != r.Country {
			return nil, fmt.Errorf("%w: %s is of country %q, the relay %s is in %q", store.ErrInvalid, r.Set, f.Country, r.Relay, r.Country)
		}
	}
	tags, err := EnabledSets(ctx, m.Store)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(r.Set, OwnPrefix) && !slices.Contains(tags, r.Set) {
		return nil, fmt.Errorf("%w: %s is not served: rayctl rules enable %s first", store.ErrInvalid, r.Set, r.Set)
	}
	rs, err := Rules(ctx, m.Store)
	if err != nil {
		return nil, err
	}
	if len(rs) >= MaxRules {
		return nil, fmt.Errorf("%w: %d rules already, the most a node keeps", store.ErrInvalid, MaxRules)
	}
	if i := slices.IndexFunc(rs, func(x Rule) bool { return x.Set == r.Set }); i >= 0 {
		return nil, fmt.Errorf("%w: rule %d is on %s already (rayctl rules enforce remove %d)", store.ErrInvalid, i+1, r.Set, i+1)
	}
	if at < 0 || at > len(rs)+1 {
		return nil, fmt.Errorf("%w: position %d: there are %d rules (-at 1 to %d)", store.ErrInvalid, at, len(rs), len(rs)+1)
	}
	if at == 0 || at == len(rs)+1 {
		rs = append(rs, r)
	} else {
		rs = slices.Insert(rs, at-1, r)
	}
	return rs, saveRules(ctx, m.Store, rs)
}

// RemoveRule removes rule n (1-based) and returns it.
func RemoveRule(ctx context.Context, st Settings, n int) (Rule, error) {
	editMu.Lock()
	defer editMu.Unlock()
	rs, err := Rules(ctx, st)
	if err != nil {
		return Rule{}, err
	}
	if n < 1 || n > len(rs) {
		return Rule{}, fmt.Errorf("%w: no rule %d (rayctl rules enforce lists them)", store.ErrInvalid, n)
	}
	r := rs[n-1]
	return r, saveRules(ctx, st, slices.Delete(rs, n-1, n))
}

// Blocked is why a rule cannot be published under a manifest, "" when
// it can (§6.1, §6.2): the node publishes no rule on a tag its accepted
// manifest lacks, nor on a CDN's ranges. own are the tags of the node's own
// sets that hold: a rule on one waits, as the sets do, for a manifest (§5),
// and goes when the manifest takes its name.
func Blocked(man *Manifest, own []string, r Rule) string {
	if strings.HasPrefix(r.Set, OwnPrefix) {
		switch {
		case r.Action == ActionRelay:
			return "relay rules go on an inside-only set of the lists, never on an own set"
		case !slices.Contains(own, r.Set):
			return "no such own set of the node (rayctl rules own)"
		case man == nil:
			return "no manifest accepted yet (rayctl rules mirror on)"
		}
		return ownClash(man, r.Set)
	}
	if man == nil {
		return "no manifest accepted yet (rayctl rules mirror on)"
	}
	f, ok := man.Set(r.Set, FormSRS)
	switch {
	case !ok:
		return fmt.Sprintf("not a set of manifest %d", man.Version)
	case f.Kind == KindCDN:
		return "a CDN's ranges, for the relay's check only"
	case r.Action == ActionRelay && f.Kind != KindInsideOnly:
		return "relay rules go on an inside-only set only, and this one is " + f.Kind
	}
	return ""
}

// HeldDirect is why a direct rule is not published: a block, node or
// relay rule above it is not (§6.1). A direct rule acts only below such
// rules all in force, so one the node leaves out never lets the directs
// after it act sooner; a direct rule above, published or not, holds
// nothing (what both match was to go direct anyway).
const HeldDirect = "a block, node or relay rule above it is not published"

// NotPublished is why each of rs is left out of the subscription under man
// with the sets tags served and the own sets own, "" for each published
// (§6.1, §6.2): a set not served or not of the manifest, a CDN's ranges,
// a relay rule on one not inside-only, and a direct rule below any of those
// but a direct one.
func NotPublished(man *Manifest, tags, own []string, rs []Rule) []string {
	out := make([]string, len(rs))
	held := false
	for i, r := range rs {
		why := Blocked(man, own, r)
		if why == "" && !strings.HasPrefix(r.Set, OwnPrefix) && !slices.Contains(tags, r.Set) {
			why = "the set is not served (rayctl rules enable " + r.Set + ")"
		}
		if why == "" && held && r.Action == ActionDirect {
			why = HeldDirect
		}
		if why != "" && r.Action != ActionDirect {
			held = true
		}
		out[i] = why
	}
	return out
}

// Published are those of rs the subscription carries (NotPublished), in
// order, a relay rule with its set's country.
func Published(man *Manifest, tags, own []string, rs []Rule) []Rule {
	var out []Rule
	for i, why := range NotPublished(man, tags, own, rs) {
		if why != "" {
			continue
		}
		r := rs[i]
		if r.Action == ActionRelay {
			f, _ := man.Set(r.Set, FormSRS)
			r.Country = f.Country
		}
		out = append(out, r)
	}
	return out
}

// RelayElsewhere is a set that a rule of published sends to the relay named
// relay though it is not of cc, the relay's country now: a relay made anew
// elsewhere, or moved by the lists. "" when there is none. A device drops
// such a rule once it sees the entry's country (§6.2), and the traffic
// would go by its user's own rules: the entry is not given while there is
// one, and the rule's fallback holds.
func RelayElsewhere(published []Rule, relay, cc string) string {
	for _, r := range published {
		if r.Action == ActionRelay && r.Relay == relay && r.Country != cc {
			return r.Set
		}
	}
	return ""
}

// published are the rules the subscription carries under man, in order.
func (m *Mirror) published(ctx context.Context, man *Manifest, tags, own []string) []Rule {
	rs, err := Rules(ctx, m.Store)
	if err != nil {
		return nil
	}
	return Published(man, tags, own, rs)
}

// RuleWarnings are the lines of rayctl status about the rules (§6.2,
// §6.3): each rule not published and why, the adaptive rules without one on
// their country's whole set or below it, and the direct rules in force.
func (m *Mirror) RuleWarnings(ctx context.Context) []string {
	if m == nil {
		return nil
	}
	var out, direct []string
	// An own set the database holds wrongly, or one the manifest took the
	// name of: said by tag and reason, never its text.
	x := m.own(ctx)
	sets, bad := x.sets, x.bad
	if x.err != nil {
		out = append(out, "rules: the node's own sets cannot be read: "+x.err.Error())
	}
	for _, p := range bad {
		out = append(out, fmt.Sprintf("rules: own set %s is not published: not as it must be: %s", p.Tag, p.Why))
	}
	var man *Manifest
	if Enabled(ctx, m.Store) {
		man = m.Current()
		for _, o := range sets {
			if why := ownClash(man, o.Tag); why != "" {
				out = append(out, fmt.Sprintf("rules: own set %s is not published: %s", o.Tag, why))
			}
		}
	}
	rs, err := Rules(ctx, m.Store)
	if err != nil || len(rs) == 0 {
		return out
	}
	tags, _ := EnabledSets(ctx, m.Store)
	for i, why := range NotPublished(man, tags, OwnTags(sets), rs) {
		r := rs[i]
		if why != "" {
			out = append(out, fmt.Sprintf("rules: enforce %s on %s is not published: %s", r.Action, r.Set, why))
		} else if r.Action == ActionDirect {
			direct = append(direct, r.Set)
		}
	}
	out = append(out, adaptiveWarnings(man, Published(man, tags, OwnTags(sets), rs))...)
	if len(direct) > 0 {
		out = append(out, "rules: direct for "+strings.Join(direct, ", "))
	}
	return out
}

// adaptiveWarnings are the lines about adaptive rules of published and the
// one on their country's whole inside-only set, <cc>-inside-only (FORMAT of
// the lists). Without that one a device does not know the country's other
// names, since it knows the sets of the rules only (§6.2), and what the
// entry refuses of them would go abroad. Above the adaptive rule and not
// adaptive itself, it takes the app first: it has every app of the country.
func adaptiveWarnings(man *Manifest, published []Rule) []string {
	alone, below := map[string][]string{}, map[string][]string{}
	for i, r := range published {
		if !r.Adaptive {
			continue
		}
		whole := r.Country + "-" + KindInsideOnly
		if f, ok := man.Set(whole, FormSRS); !ok || f.Kind != KindInsideOnly {
			continue
		}
		switch at := slices.IndexFunc(published, func(x Rule) bool { return x.Set == whole }); {
		case at < 0:
			alone[whole] = append(alone[whole], r.Set)
		case at < i && !published[at].Adaptive:
			below[whole] = append(below[whole], r.Set)
		}
	}
	var out []string
	for _, whole := range slices.Sorted(maps.Keys(alone)) {
		out = append(out, fmt.Sprintf("rules: adaptive for %s, and no rule on %s: devices do not know the other names of that set, "+
			"and may take them through the node, abroad", strings.Join(alone[whole], ", "), whole))
	}
	for _, whole := range slices.Sorted(maps.Keys(below)) {
		out = append(out, fmt.Sprintf("rules: adaptive for %s does nothing: the rule on %s stands above and takes the app first "+
			"(add the adaptive one above it, with -at)", strings.Join(below[whole], ", "), whole))
	}
	return out
}

// AttestSets are the node's sets as app-attest-v1 weighs a stream's tag
// (spec/app-attest-v1.md §5, §7.1): the version of the accepted manifest,
// the tags of its sets and of the own sets it publishes, and those a
// published enforce rule keeps off the node: a block rule's, and a relay
// rule's that is not adaptive and has not the node as its fallback (the
// node takes no bank abroad, §7.1 there, item 4). Nothing while the mirror is off or has no manifest:
// every tag is then unknown.
func (m *Mirror) AttestSets(ctx context.Context) (version uint64, known, blocked []string) {
	if m == nil || !Enabled(ctx, m.Store) {
		return 0, nil, nil
	}
	man := m.Current()
	if man == nil {
		return 0, nil, nil
	}
	tags, err := EnabledSets(ctx, m.Store)
	if err != nil {
		tags = nil
	}
	for _, f := range man.Files {
		if t := f.Tag(); !slices.Contains(known, t) {
			known = append(known, t)
		}
	}
	own, err := m.OwnSets(ctx)
	if err != nil {
		own = nil // not read: not published (Field)
	}
	for _, o := range publishedOwn(own, man) {
		known = append(known, o.Tag)
	}
	for _, r := range m.published(ctx, man, tags, OwnTags(own)) {
		if r.Action == ActionBlock || r.Action == ActionRelay && r.Fallback != FallbackNode && !r.Adaptive {
			blocked = append(blocked, r.Set)
		}
	}
	slices.Sort(known)
	return man.Version, known, blocked
}

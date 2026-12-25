package policylive

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// SourceCase is one source rule and what it does to a client arriving from the
// IPv4 loopback address and from the IPv6 one.
//
// THE COUNTRIES ARE MADE UP: real ones cannot be connected from on one machine,
// so CN holds 127.0.0.0/8, AQ holds only ::1 and VA a documentation range.
type SourceCase struct {
	Name   string
	Policy *protocol.DestinationPolicy
	// From4 and From6 say whether the connection is delivered.
	From4, From6 bool
	// BlockObserved makes the core block what the observe rule s1 matches, so
	// that a match can be seen. StartSourceFunc applies it to the compiled
	// configuration.
	BlockObserved bool
	// Routed gives both listeners routes, so the rule is compiled per segment.
	Routed bool
	// DualStack makes the first listener listen on "::" instead of 127.0.0.1,
	// so the core sees the IPv4 client on an IPv6 socket, as an IPv4-mapped
	// address unless it unmaps it.
	DualStack bool
}

// Listen4 is the address the first listener of the case listens on.
func (c SourceCase) Listen4() string {
	if c.DualStack {
		return "::"
	}
	return "127.0.0.1"
}

// StartSourceFunc starts the core for a case, serving SourceSnapshot's two
// listeners on 127.0.0.1:ports[0] and [::1]:ports[1], and returns once both
// accept.
type StartSourceFunc func(t *testing.T, test SourceCase, ports [2]int)

// SourceCases is the matrix for a country source rule.
func SourceCases(t *testing.T) []SourceCase {
	t.Helper()
	ranges := map[string]string{"AQ": "::1/128", "CN": "127.0.0.0/8", "VA": "192.0.2.0/24"}
	rule := func(action protocol.RuleAction, not bool, countries []string, cidrs ...string) *protocol.DestinationPolicy {
		policy := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
			{ID: "s1", Action: action, SourceCountries: countries, SourceNot: not},
		}}
		// A plain set of addresses is source_cidrs; beside countries, or
		// negated, they are source_extra_cidrs.
		if len(countries) == 0 && !not {
			policy.Rules[0].SourceCIDRs = cidrs
		} else {
			policy.Rules[0].SourceExtraCIDRs = cidrs
		}
		for _, code := range countries {
			packed, err := protocol.PackCountryRanges([]netip.Prefix{netip.MustParsePrefix(ranges[code])})
			if err != nil {
				t.Fatal(err)
			}
			policy.Countries = append(policy.Countries, protocol.CountryRanges{Code: code, Ranges: packed})
		}
		return policy
	}
	block, observe := protocol.RuleBlock, protocol.RuleObserve
	cn, aq := []string{"CN"}, []string{"AQ"}
	return []SourceCase{
		{Name: "a country is refused", Policy: rule(block, false, cn), From6: true},
		{Name: "all but an IPv4 only country", Policy: rule(block, true, cn), From4: true},
		{Name: "an IPv6 country", Policy: rule(block, false, aq), From4: true},
		{Name: "all but an IPv6 only country", Policy: rule(block, true, aq), From6: true},
		{Name: "countries and CIDRs", Policy: rule(block, false, cn, "::1/128")},
		{Name: "all but countries and CIDRs", Policy: rule(block, true, cn, "::1/128"), From4: true, From6: true},
		{Name: "a country nobody is in", Policy: rule(block, false, []string{"VA"}), From4: true, From6: true},
		{Name: "all but CIDRs", Policy: rule(block, true, nil, "127.0.0.0/8"), From4: true},
		{Name: "observe a country", Policy: rule(observe, false, cn), From6: true, BlockObserved: true},
		{Name: "observe all but a country", Policy: rule(observe, true, cn), From4: true, BlockObserved: true},
		{Name: "dual stack, a country is refused", Policy: rule(block, false, cn), From6: true, DualStack: true},
		{Name: "dual stack, all but a country", Policy: rule(block, true, cn), From4: true, DualStack: true},
		{Name: "dual stack, a plain CIDR is refused", Policy: rule(block, false, nil, "127.0.0.0/8"), From6: true, DualStack: true},
		{Name: "routed, a country is refused", Policy: rule(block, false, cn), From6: true, Routed: true},
		{Name: "routed, all but an IPv4 only country", Policy: rule(block, true, cn), From4: true, Routed: true},
	}
}

// SourceSnapshot is the roster and the two listeners of a source case.
func SourceSnapshot(test SourceCase, listenerConfig4, listenerConfig6 []byte) core.Snapshot {
	snapshot := Snapshot(test.Policy, listenerConfig4)
	second := protocol.NewListenerKey(2)
	snapshot.Listeners = append(snapshot.Listeners, protocol.Listener{Key: second, Config: listenerConfig6})
	snapshot.Clients[0].Listeners = append(snapshot.Clients[0].Listeners, second)
	if test.Routed {
		// The route keeps the exit local and takes the sink's address, so the
		// connection goes through its segment.
		routes := []protocol.RouteRule{{ID: "r1", CIDRs: []string{"127.0.0.1/32"}, Exit: protocol.LocalExit}}
		snapshot.Transit = &protocol.Transit{Routes: []protocol.ListenerRoutes{
			{Listener: protocol.NewListenerKey(1), Rules: routes},
			{Listener: second, Rules: routes},
		}}
	}
	return snapshot
}

// RunSourceCases runs every case against the core start launches.
func RunSourceCases(t *testing.T, clientBinary string, start StartSourceFunc) {
	t.Helper()
	for _, test := range SourceCases(t) {
		t.Run(test.Name, func(t *testing.T) {
			t.Parallel()
			RunSourceCase(t, clientBinary, test, start)
		})
	}
}

// RunSourceCase runs one case.
func RunSourceCase(t *testing.T, clientBinary string, test SourceCase, start StartSourceFunc) {
	t.Helper()
	sink := newSink(t)
	ports := [2]int{FreePort(t), FreePort(t)}
	start(t, test, ports)
	for _, from := range []struct {
		name, host string
		port       int
		delivered  bool
	}{
		{"IPv4", "127.0.0.1", ports[0], test.From4},
		{"IPv6", "::1", ports[1], test.From6},
	} {
		socks := StartSOCKSClientTo(t, clientBinary, from.host, from.port)
		sink.reset()
		payload := []byte(fmt.Sprintf("from %s\n", from.name))
		if err := SOCKSSend(t, socks, "127.0.0.1", sink.port(), payload); err != nil {
			t.Fatalf("%s: %v", from.name, err)
		}
		if got := sink.await(payload, 2*time.Second); got != from.delivered {
			t.Errorf("from %s: delivered = %v, want %v", from.name, got, from.delivered)
		}
	}
}

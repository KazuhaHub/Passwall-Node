package core

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

func packed(t *testing.T, cidrs ...string) string {
	t.Helper()
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	out, err := protocol.PackCountryRanges(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func plannedSets(t *testing.T, countries []protocol.CountryRanges, rules ...protocol.DestinationRule) (PolicyPlan, []SourceSet) {
	t.Helper()
	policy := &protocol.DestinationPolicy{Rules: rules, Countries: countries}
	plan, err := PlanPolicy(policy, nil, []protocol.ListenerKey{"lst_1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := PlanSourceSets(&plan, policy.Countries)
	if err != nil {
		t.Fatal(err)
	}
	return plan, sets
}

func texts(set SourceSet) []string {
	out := make([]string, len(set.Prefixes))
	for i, prefix := range set.Prefixes {
		out[i] = prefix.String()
	}
	return out
}

func TestPlainCIDRRulesHaveNoSourceSet(t *testing.T) {
	plan, sets := plannedSets(t, nil,
		protocol.DestinationRule{ID: "s1", Action: protocol.RuleBlock, SourceCIDRs: []string{"203.0.113.0/24"}})
	if len(sets) != 0 || plan.Rules[0].Source != nil || len(plan.Rules[0].Rule.SourceCIDRs) != 1 {
		t.Fatalf("a plain rule changed: %+v, sets %v", plan.Rules[0], sets)
	}
}

func TestASourceSetIsTheUnionOfCountriesAndCIDRsAndIsShared(t *testing.T) {
	countries := []protocol.CountryRanges{
		{Code: "AA", Ranges: packed(t, "10.0.0.0/8", "2001:db8::/32")},
		{Code: "BB", Ranges: packed(t, "192.0.2.0/24")},
	}
	policy := []protocol.DestinationRule{
		{ID: "s1", Action: protocol.RuleBlock, SourceCountries: []string{"AA", "BB"}, SourceExtraCIDRs: []string{"10.1.0.0/16", "198.51.100.0/24"}},
		{ID: "s3", Action: protocol.RuleBlock, SourceCountries: []string{"BB"}},
		// The same addresses as s1, written without the CIDR a country already
		// covers: one set.
		{ID: "s2", Action: protocol.RuleObserve, SourceCountries: []string{"AA", "BB"}, SourceExtraCIDRs: []string{"198.51.100.0/24"}, SourceNot: true},
	}
	plan, sets := plannedSets(t, countries, policy...)
	if len(sets) != 2 {
		t.Fatalf("sets = %v", sets)
	}
	want := []string{"10.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"}
	if got := texts(sets[0]); !reflect.DeepEqual(got, want) {
		t.Fatalf("union = %v, want %v", got, want)
	}
	for i, ref := range []SourceRef{{Set: 0}, {Set: 1}, {Set: 0, Not: true}} {
		rule := plan.Rules[i]
		if rule.Source == nil || *rule.Source != ref {
			t.Errorf("rule %s source = %+v, want %+v", rule.Rule.ID, rule.Source, ref)
		}
		if rule.Rule.SourceCIDRs != nil || rule.Rule.SourceCountries != nil || rule.Rule.SourceNot {
			t.Errorf("rule %s still carries its own source fields", rule.Rule.ID)
		}
	}
	if !sets[0].Negated || sets[1].Negated {
		t.Errorf("negated = %v, %v", sets[0].Negated, sets[1].Negated)
	}
}

func TestANegatedCIDRRuleUsesASet(t *testing.T) {
	plan, sets := plannedSets(t, nil,
		protocol.DestinationRule{ID: "s1", Action: protocol.RuleBlock, SourceExtraCIDRs: []string{"203.0.113.0/24"}, SourceNot: true})
	if len(sets) != 1 || plan.Rules[0].Source == nil || !plan.Rules[0].Source.Not {
		t.Fatalf("plan = %+v, sets = %v", plan.Rules[0], sets)
	}
}

func TestPlanningSourceSetsLeavesThePolicyAlone(t *testing.T) {
	rule := protocol.DestinationRule{ID: "s1", Action: protocol.RuleBlock, SourceExtraCIDRs: []string{"203.0.113.0/24"}, SourceNot: true}
	policy := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{rule}}
	plan, err := PlanPolicy(policy, nil, []protocol.ListenerKey{"lst_1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PlanSourceSets(&plan, nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(policy.Rules[0], rule) {
		t.Fatalf("policy was changed: %+v", policy.Rules[0])
	}
}

// Each set is counted once, and together they are bounded: a policy whose rules
// each build a different large set is refused rather than written out.
func TestSourceSetsOverTheBoundRejectThePolicy(t *testing.T) {
	prefixes := make([]netip.Prefix, 0, protocol.MaxPolicyCountryRanges)
	for i := range protocol.MaxPolicyCountryRanges {
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 15), byte(i >> 7), byte(i << 1)}), 32))
	}
	all, err := protocol.PackCountryRanges(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	var rules []protocol.DestinationRule
	for i, extra := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		rules = append(rules, protocol.DestinationRule{ID: "s" + string(rune('1'+i)), Action: protocol.RuleBlock,
			SourceCountries: []string{"AA"}, SourceExtraCIDRs: []string{extra}})
	}
	policy := &protocol.DestinationPolicy{Rules: rules, Countries: []protocol.CountryRanges{{Code: "AA", Ranges: all}}}
	plan, err := PlanPolicy(policy, nil, []protocol.ListenerKey{"lst_1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = PlanSourceSets(&plan, policy.Countries)
	var policyErr *PolicyError
	if !errors.As(err, &policyErr) || policyErr.Code != protocol.IssueDestinationPolicyRejected {
		t.Fatalf("error = %v, want the policy rejected", err)
	}
}

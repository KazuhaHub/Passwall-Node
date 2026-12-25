package singbox

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

func plainSourcePolicy() *protocol.DestinationPolicy {
	return &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
		{ID: "s1", Action: protocol.RuleBlock, SourceCIDRs: []string{"198.51.100.0/24", "203.0.113.0/24"}},
		{ID: "s2", Action: protocol.RuleObserve, SourceCIDRs: []string{"192.0.2.0/24"}},
	}}
}

// A source rule that names no country and is not negated compiles to the bytes
// it always did.
func TestPlainSourceRulesCompileAsTheyDidBeforeSourceSets(t *testing.T) {
	_, artifact := compilePolicy(t, policySnapshot(t, plainSourcePolicy()))
	const before = "7a267d5a591246b129bf02425e232371dd63ed4c561341df7d305aa2d568fe2c"
	if artifact.Digest != before {
		t.Fatalf("digest = %s, want %s", artifact.Digest, before)
	}
}

func countryTable(t *testing.T, code string, cidrs ...string) protocol.CountryRanges {
	t.Helper()
	var prefixes []netip.Prefix
	for _, cidr := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(cidr))
	}
	packed, err := protocol.PackCountryRanges(prefixes)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.CountryRanges{Code: code, Ranges: packed}
}

// ruleStrings is every rule that refers to a source set, as JSON.
func sourceRules(t *testing.T, config policyConfig) []string {
	t.Helper()
	var out []string
	for _, rule := range config.rules(t) {
		if encoded := ruleString(rule); strings.Contains(encoded, "psp-src-") {
			out = append(out, encoded)
		}
	}
	return out
}

func countrySourcePolicy(t *testing.T) *protocol.DestinationPolicy {
	return &protocol.DestinationPolicy{
		Countries: []protocol.CountryRanges{countryTable(t, "CN", "1.0.1.0/24", "2001:250::/31")},
		Rules: []protocol.DestinationRule{
			{ID: "s1", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}, SourceExtraCIDRs: []string{"203.0.113.0/24"}},
			{ID: "s2", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}, SourceExtraCIDRs: []string{"203.0.113.0/24"}, SourceNot: true,
				Inbounds: []protocol.ListenerKey{"lst_1"}},
		},
	}
}

// The ranges are written once, as an inline rule set. Negation inverts that
// condition ONLY: inverting the rule would negate its inbound too and block
// every connection to every other listener.
func TestCountryRulesCompileToOneSharedRuleSet(t *testing.T) {
	config, artifact := compilePolicy(t, policySnapshot(t, countrySourcePolicy(t)))
	if len(artifact.Assets) != 0 {
		t.Fatalf("sing-box needs no file: %v", artifact.Assets)
	}
	wantSets := []any{map[string]any{"type": "inline", "tag": "psp-src-0", "rules": []any{map[string]any{
		"source_ip_cidr": []any{"1.0.1.0/24", "203.0.113.0/24", "2001:250::/31"},
	}}}}
	if got := config.Route["rule_set"]; !reflect.DeepEqual(got, wantSets) {
		t.Fatalf("rule_set = %v", got)
	}
	want := []string{
		`{"action":"reject","rule_set":["psp-src-0"]}`,
		`{"action":"reject","mode":"and","rules":[{"inbound":["psp-lst_1"]},{"invert":true,"rule_set":["psp-src-0"]}],"type":"logical"}`,
	}
	got := sourceRules(t, config)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %v", strings.Join(got, "\n"))
	}
}

// The egress split and the guard add an inbound condition to DEFAULT rules.
// A negated rule must therefore never be one, whatever else it says.
func TestANegatedRuleKeepsItsInboundOutsideTheInversion(t *testing.T) {
	policy := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
		{ID: "s1", Action: protocol.RuleObserve, SourceExtraCIDRs: []string{"192.0.2.0/24"}, SourceNot: true},
	}}
	snapshot := routedSnapshot(t, policy)
	rules := compiledRules(t, snapshot)
	found := 0
	for _, rule := range rules {
		if !strings.Contains(rule, "psp-src-0") {
			continue
		}
		found++
		if !strings.Contains(rule, `"type":"logical"`) || !strings.Contains(rule, `{"invert":true,"rule_set":["psp-src-0"]}`) {
			t.Errorf("rule = %s", rule)
		}
	}
	// The unrouted listener, the two route segments and the default one.
	if found != 4 {
		t.Fatalf("rules naming the set = %d in %s", found, strings.Join(rules, "\n"))
	}
}

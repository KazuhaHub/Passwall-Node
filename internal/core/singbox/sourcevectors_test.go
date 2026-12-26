package singbox

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/KazuhaHub/passwall-protocol/protocol"
	"github.com/KazuhaHub/passwall-protocol/protocol/conformance"
)

// The protocol's source vectors, judged on the compiled rule sets.
func TestCompiledSourceRulesAgreeWithTheConformanceVectors(t *testing.T) {
	ran := 0
	for _, vector := range conformance.DestinationMatchVectors {
		if vector.Input.Source == "" || !slices.ContainsFunc(vector.Policy.Rules, func(rule protocol.DestinationRule) bool {
			return len(rule.SourceCountries) > 0 || len(rule.SourceExtraCIDRs) > 0 || rule.SourceNot
		}) {
			continue
		}
		ran++
		t.Run(vector.Name, func(t *testing.T) {
			config, _ := compilePolicy(t, policySnapshot(t, vector.Policy))
			source := netip.MustParseAddr(vector.Input.Source).Unmap()
			inside := false
			for _, entry := range config.Route["rule_set"].([]any) {
				rule := entry.(map[string]any)["rules"].([]any)[0].(map[string]any)
				for _, text := range rule["source_ip_cidr"].([]any) {
					inside = inside || netip.MustParsePrefix(text.(string)).Contains(source)
				}
			}
			applies := func(condition map[string]any) bool {
				inbounds, ok := condition["inbound"].([]any)
				return !ok || vector.Input.Inbound == "" || slices.Contains(inbounds, any("psp-"+string(vector.Input.Inbound)))
			}
			matched := false
			for _, rule := range config.rules(t) {
				if _, ok := rule["rule_set"]; ok {
					matched = applies(rule) && inside
					continue
				}
				members, ok := rule["rules"].([]any)
				if !ok {
					continue
				}
				all := true
				for _, member := range members {
					condition := member.(map[string]any)
					if _, ok := condition["rule_set"]; ok {
						all = all && inside != (condition["invert"] == true)
					} else {
						all = all && applies(condition)
					}
				}
				matched = all
			}
			if want := vector.Verdict != "default"; matched != want {
				t.Fatalf("matched = %v, want verdict %s", matched, vector.Verdict)
			}
		})
	}
	if ran < 10 {
		t.Fatalf("only %d source vectors", ran)
	}
}

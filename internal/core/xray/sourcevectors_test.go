package xray

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/KazuhaHub/passwall-protocol/protocol"
	"github.com/KazuhaHub/passwall-protocol/protocol/conformance"
)

// The protocol's source vectors, judged on what was compiled: the sets as the
// file holds them, read the way Xray reads them.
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
			config, artifact := compilePolicy(t, policySnapshot(t, vector.Policy))
			_, sets := sourceFile(t, artifact)
			source := netip.MustParseAddr(vector.Input.Source).Unmap()
			matched := false
			for _, rule := range config.rules(t) {
				if rule["ruleTag"] != "psp-s1" {
					continue
				}
				if inbounds, ok := rule["inboundTag"].([]any); ok && vector.Input.Inbound != "" &&
					!slices.Contains(inbounds, any("psp-"+string(vector.Input.Inbound))) {
					continue
				}
				entry := rule["sourceIP"].([]any)[0].(string)
				code := entry[strings.LastIndex(entry, ":")+1:]
				code, negated := strings.CutPrefix(code, "!")
				family, inside := false, false
				for _, text := range sets[code] {
					prefix := netip.MustParsePrefix(text)
					family = family || prefix.Addr().Is4() == source.Is4()
					inside = inside || prefix.Contains(source)
				}
				// Xray: no range of the family, no match, negated or not.
				matched = family && inside != negated
			}
			if want := vector.Verdict != "default"; matched != want {
				t.Fatalf("matched = %v, want verdict %s (sets %v)", matched, vector.Verdict, sets)
			}
		})
	}
	if ran < 10 {
		t.Fatalf("only %d source vectors", ran)
	}
}

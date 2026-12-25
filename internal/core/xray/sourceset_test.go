package xray

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

func plainSourcePolicy() *protocol.DestinationPolicy {
	return &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
		{ID: "s1", Action: protocol.RuleBlock, SourceCIDRs: []string{"198.51.100.0/24", "203.0.113.0/24"}},
		{ID: "s2", Action: protocol.RuleObserve, SourceCIDRs: []string{"192.0.2.0/24"}},
	}}
}

// A source rule that names no country and is not negated compiles to the bytes
// it always did, so no deployed node restarts its core over this feature.
func TestPlainSourceRulesCompileAsTheyDidBeforeSourceSets(t *testing.T) {
	_, artifact := compilePolicy(t, policySnapshot(t, plainSourcePolicy()))
	const before = "4279d26345e46fc3304092f0c9b4d1fb623f7083bf47b3fa9677b6208c2815a8"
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

// fields reads one level of protobuf: the length-delimited and varint fields,
// which are all GeoIPList has.
func fields(t *testing.T, data []byte, visit func(number int, bytes []byte, value uint64)) {
	t.Helper()
	for len(data) > 0 {
		key, n := binary.Uvarint(data)
		data = data[n:]
		value, n := binary.Uvarint(data)
		if n <= 0 {
			t.Fatal("truncated protobuf")
		}
		data = data[n:]
		switch key & 7 {
		case 0:
			visit(int(key>>3), nil, value)
		case 2:
			visit(int(key>>3), data[:value], 0)
			data = data[value:]
		default:
			t.Fatalf("unexpected wire type %d", key&7)
		}
	}
}

// decodeGeoIP reads a geoip.dat GeoIPList as set code -> CIDRs.
func decodeGeoIP(t *testing.T, data []byte) map[string][]string {
	t.Helper()
	sets := map[string][]string{}
	fields(t, data, func(number int, entry []byte, _ uint64) {
		if number != 1 {
			t.Fatalf("GeoIPList field %d", number)
		}
		code := ""
		fields(t, entry, func(number int, inner []byte, _ uint64) {
			switch number {
			case 1:
				code = string(inner)
				sets[code] = []string{}
			case 2:
				var address netip.Addr
				bits := 0
				fields(t, inner, func(number int, ip []byte, value uint64) {
					if number == 1 {
						address, _ = netip.AddrFromSlice(ip)
					} else {
						bits = int(value)
					}
				})
				sets[code] = append(sets[code], netip.PrefixFrom(address, bits).String())
			}
		})
	})
	return sets
}

// sourceFile is the one asset of an artifact, decoded, and its name.
func sourceFile(t *testing.T, artifact agentcore.Artifact) (string, map[string][]string) {
	t.Helper()
	if len(artifact.Assets) != 1 {
		t.Fatalf("assets = %d, want one", len(artifact.Assets))
	}
	asset := artifact.Assets[0]
	if asset.Name != agentcore.NewSourceAsset(asset.Data).Name || !reflect.DeepEqual(agentcore.ReferencedAssets(artifact.Config), []string{asset.Name}) {
		t.Fatalf("asset %q is not what the config references: %v", asset.Name, agentcore.ReferencedAssets(artifact.Config))
	}
	return asset.Name, decodeGeoIP(t, asset.Data)
}

func sourcesByRule(rules []map[string]any) map[string]any {
	out := map[string]any{}
	for _, rule := range rules {
		if source, ok := rule["sourceIP"]; ok {
			out[rule["ruleTag"].(string)] = source
		}
	}
	return out
}

func TestPlainSourceRulesNeedNoFile(t *testing.T) {
	_, artifact := compilePolicy(t, policySnapshot(t, plainSourcePolicy()))
	if len(artifact.Assets) != 0 {
		t.Fatalf("assets = %v", artifact.Assets)
	}
}

// One rule is one set: the union of its countries and CIDRs, so that negation
// negates the whole union. Two sourceIP entries would be ORed by Xray.
func TestCountryRulesCompileToOneEntryInASourceFile(t *testing.T) {
	policy := &protocol.DestinationPolicy{
		Countries: []protocol.CountryRanges{countryTable(t, "CN", "1.0.1.0/24", "2001:250::/31")},
		Rules: []protocol.DestinationRule{
			{ID: "s1", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}, SourceExtraCIDRs: []string{"203.0.113.0/24"}},
			{ID: "s2", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}, SourceExtraCIDRs: []string{"203.0.113.0/24"}, SourceNot: true},
		},
	}
	config, artifact := compilePolicy(t, policySnapshot(t, policy))
	name, sets := sourceFile(t, artifact)
	want := map[string][]string{"S0": {"1.0.1.0/24", "203.0.113.0/24", "2001:250::/31"}}
	if !reflect.DeepEqual(sets, want) {
		t.Fatalf("sets = %v, want %v", sets, want)
	}
	got := sourcesByRule(config.rules(t))
	if !reflect.DeepEqual(got, map[string]any{
		"psp-s1": []any{"ext:" + name + ":S0"},
		"psp-s2": []any{"ext:" + name + ":!S0"},
	}) {
		t.Fatalf("sourceIP = %v", got)
	}
}

// Xray matches no address of a family a set has no range of, EVEN NEGATED, so a
// negated IPv4-only set would admit every IPv6 source. An unreachable
// placeholder of the missing family closes that.
func TestANegatedSetHoldsBothAddressFamilies(t *testing.T) {
	for _, test := range []struct {
		cidr string
		want []string
	}{
		{"192.0.2.0/24", []string{"192.0.2.0/24", "::/128"}},
		{"2001:db8::/32", []string{"0.0.0.0/32", "2001:db8::/32"}},
	} {
		policy := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
			{ID: "s1", Action: protocol.RuleBlock, SourceExtraCIDRs: []string{test.cidr}, SourceNot: true},
		}}
		config, artifact := compilePolicy(t, policySnapshot(t, policy))
		name, sets := sourceFile(t, artifact)
		if !reflect.DeepEqual(sets["S0"], test.want) {
			t.Errorf("%s: set = %v, want %v", test.cidr, sets["S0"], test.want)
		}
		if got := sourcesByRule(config.rules(t))["psp-s1"]; !reflect.DeepEqual(got, []any{"ext:" + name + ":!S0"}) {
			t.Errorf("%s: sourceIP = %v", test.cidr, got)
		}
	}
}

func TestTheSourceFileNameAndDigestFollowTheRanges(t *testing.T) {
	compile := func(cidr string) agentcore.Artifact {
		policy := &protocol.DestinationPolicy{
			Countries: []protocol.CountryRanges{countryTable(t, "CN", cidr)},
			Rules:     []protocol.DestinationRule{{ID: "s1", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}}},
		}
		_, artifact := compilePolicy(t, policySnapshot(t, policy))
		return artifact
	}
	a, b, again := compile("1.0.1.0/24"), compile("1.0.2.0/24"), compile("1.0.1.0/24")
	if a.Assets[0].Name == b.Assets[0].Name || a.Digest == b.Digest {
		t.Fatal("different ranges kept the file name or the digest")
	}
	if a.Assets[0].Name != again.Assets[0].Name || a.Digest != again.Digest {
		t.Fatal("the same ranges compiled twice differ")
	}
}

// Every segment of a routed listener refers to the one set, and the set is
// counted once against the routed budget: per segment, this one would be far
// over it.
func TestRoutedSegmentsShareOneSourceSet(t *testing.T) {
	var cidrs []string
	for i := range 200_000 {
		cidrs = append(cidrs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 15), byte(i >> 7), byte(i << 1)}), 32).String())
	}
	policy := &protocol.DestinationPolicy{
		Countries: []protocol.CountryRanges{countryTable(t, "CN", cidrs...)},
		Rules:     []protocol.DestinationRule{{ID: "s1", Action: protocol.RuleBlock, SourceCountries: []string{"CN"}, SourceNot: true}},
	}
	snapshot := routedSnapshot(t, policy)
	snapshot.Transit.Routes[0].Rules = append(snapshot.Transit.Routes[0].Rules,
		protocol.RouteRule{ID: "r3", CIDRs: []string{"10.8.0.0/16"}, Exit: "lnk_8"},
		protocol.RouteRule{ID: "r4", CIDRs: []string{"10.7.0.0/16"}, Exit: "lnk_8"},
		protocol.RouteRule{ID: "r5", CIDRs: []string{"10.6.0.0/16"}, Exit: "lnk_8"},
		protocol.RouteRule{ID: "r6", CIDRs: []string{"10.5.0.0/16"}, Exit: "lnk_8"},
	)
	config, artifact := compileRoutes(t, snapshot)
	name, _ := sourceFile(t, artifact)
	segments := 0
	for _, rule := range config.Routing.Rules {
		tag, _ := rule["ruleTag"].(string)
		if !strings.HasPrefix(tag, "psp-s1") {
			continue
		}
		segments++
		if !reflect.DeepEqual(rule["sourceIP"], []any{"ext:" + name + ":!S0"}) {
			t.Fatalf("%s sourceIP = %v", tag, rule["sourceIP"])
		}
	}
	// The unrouted listener's rule, and one per segment of the routed one.
	if segments != 8 {
		t.Fatalf("source rules = %d, want 8", segments)
	}
}

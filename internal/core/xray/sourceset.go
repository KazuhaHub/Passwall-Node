package xray

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// applySourceSets puts the plan's source sets (see agentcore.PlanSourceSets)
// into one geoip.dat file and leaves each of their rules with a single sourceIP
// entry naming its set there, "ext:<file>:<set>" or "ext:<file>:!<set>". The
// configuration then holds one entry per rule, as it does for geoip:!cn, and
// not tens of thousands of ranges.
//
// The returned file is nil when no rule needs one, and the plan is then as it
// was, byte for byte.
func applySourceSets(plan *agentcore.PolicyPlan, countries []protocol.CountryRanges) (*agentcore.Asset, int, error) {
	sets, err := agentcore.PlanSourceSets(plan, countries)
	if err != nil || len(sets) == 0 {
		return nil, 0, err
	}
	var list []byte
	for index, set := range sets {
		prefixes := set.Prefixes
		if set.Negated {
			prefixes = withBothFamilies(prefixes)
		}
		list = appendBytesField(list, 1, geoIP(setCode(index), prefixes))
	}
	asset := agentcore.NewSourceAsset(list)
	for index := range plan.Rules {
		ref := plan.Rules[index].Source
		if ref == nil {
			continue
		}
		not := ""
		if ref.Not {
			not = "!"
		}
		plan.Rules[index].Rule.SourceCIDRs = []string{"ext:" + asset.Name + ":" + not + setCode(ref.Set)}
		plan.Rules[index].Source = nil
	}
	return &asset, agentcore.SourceSetEntries(sets), nil
}

// setCode is the name of a set in the file. Xray uppercases the code of a
// reference before it looks, and reads its length as one byte.
func setCode(index int) string { return fmt.Sprintf("S%d", index) }

// withBothFamilies gives a set that is negated somewhere an entry of each
// address family.
//
// XRAY MATCHES NO ADDRESS OF A FAMILY THE SET HAS NO RANGE OF, NEGATED OR NOT
// (HeuristicIPMatcher.matchAddr in common/geodata). A negated IPv4-only set
// would therefore admit every IPv6 source: fail open. The placeholders are the
// unspecified addresses, which no connection comes from, so they change nothing
// but that. A set that is also used un-negated gains them harmlessly.
func withBothFamilies(prefixes []netip.Prefix) []netip.Prefix {
	is4 := func(p netip.Prefix) bool { return p.Addr().Is4() }
	is6 := func(p netip.Prefix) bool { return !p.Addr().Is4() }
	out := slices.Clone(prefixes)
	if !slices.ContainsFunc(prefixes, is4) {
		out = slices.Insert(out, 0, netip.PrefixFrom(netip.IPv4Unspecified(), 32))
	}
	if !slices.ContainsFunc(prefixes, is6) {
		out = append(out, netip.PrefixFrom(netip.IPv6Unspecified(), 128))
	}
	return out
}

// geoIP encodes one GeoIP message of Xray's geodata.proto: code = 1,
// repeated CIDR cidr = 2 {bytes ip = 1; uint32 prefix = 2}. The file is a
// GeoIPList, repeated GeoIP = 1. Xray's reader scans for the code as the first
// field of an entry, so it is written first.
func geoIP(code string, prefixes []netip.Prefix) []byte {
	out := appendBytesField(nil, 1, []byte(code))
	var cidr []byte
	for _, prefix := range prefixes {
		cidr = appendBytesField(cidr[:0], 1, prefix.Addr().AsSlice())
		cidr = binary.AppendUvarint(append(cidr, 2<<3), uint64(prefix.Bits()))
		out = appendBytesField(out, 2, cidr)
	}
	return out
}

// appendBytesField appends a length-delimited protobuf field.
func appendBytesField(out []byte, number int, value []byte) []byte {
	out = binary.AppendUvarint(out, uint64(number)<<3|2)
	out = binary.AppendUvarint(out, uint64(len(value)))
	return append(out, value...)
}

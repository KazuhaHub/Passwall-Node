package core

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// SourceRef is what a planned rule matches its source against when that is not
// plain SourceCIDRs: one set of the compile's SourceSets, or (Not) every
// source outside it.
type SourceRef struct {
	Set int
	Not bool
}

// SourceSet is the union of some rules' countries and SourceExtraCIDRs: sorted, and
// with nothing contained in another entry.
type SourceSet struct {
	Prefixes []netip.Prefix
	// Negated reports whether any rule matches the sources outside the set.
	Negated bool
}

// PlanSourceSets moves every rule that uses the source set fields
// (SourceCountries, SourceExtraCIDRs, SourceNot) onto a source set: the rule
// gets a Source and loses those fields. Such a rule never carries SourceCIDRs
// (see protocol.CapabilitySourceCountries). Other rules are left exactly as
// they were.
//
// ONE RULE, ONE SET. A core ORs the separate source conditions of a rule, so
// "not in the countries" next to "not in the CIDRs" would mean "outside either"
// and refuse the very sources the rule admits. The union is taken here, before
// any negation, and rules with the same union share it.
func PlanSourceSets(plan *PolicyPlan, countries []protocol.CountryRanges) ([]SourceSet, error) {
	var sets []SourceSet
	var rules []PlannedRule
	index := map[string]int{}
	unpacked := map[string][]netip.Prefix{}
	entries := 0
	for position, planned := range plan.Rules {
		rule := planned.Rule
		if len(rule.SourceCountries) == 0 && len(rule.SourceExtraCIDRs) == 0 && !rule.SourceNot {
			continue
		}
		var union []netip.Prefix
		for _, code := range rule.SourceCountries {
			prefixes, known := unpacked[code]
			if !known {
				at := slices.IndexFunc(countries, func(c protocol.CountryRanges) bool { return c.Code == code })
				if at < 0 {
					return nil, sourceSetError(fmt.Errorf("rule %s names country %q, which the policy does not carry", rule.ID, code))
				}
				var err error
				if prefixes, err = protocol.UnpackCountryRanges(countries[at].Ranges); err != nil {
					return nil, sourceSetError(fmt.Errorf("country %q: %w", code, err))
				}
				unpacked[code] = prefixes
			}
			union = append(union, prefixes...)
		}
		for _, text := range rule.SourceExtraCIDRs {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return nil, sourceSetError(fmt.Errorf("rule %s: %w", rule.ID, err))
			}
			union = append(union, prefix.Masked())
		}
		if len(union) == 0 {
			// Negating nothing would be every source. Validation refuses this.
			return nil, sourceSetError(fmt.Errorf("rule %s has an empty source set", rule.ID))
		}
		union = compactPrefixes(union)
		key := prefixKey(union)
		set, shared := index[key]
		if !shared {
			set = len(sets)
			index[key] = set
			sets = append(sets, SourceSet{Prefixes: union})
			if entries += len(union); entries > MaxRoutedEntries {
				return nil, sourceSetError(fmt.Errorf("the source sets hold more than %d ranges", MaxRoutedEntries))
			}
		}
		sets[set].Negated = sets[set].Negated || rule.SourceNot
		if rules == nil {
			rules = slices.Clone(plan.Rules)
		}
		rules[position].Source = &SourceRef{Set: set, Not: rule.SourceNot}
		rules[position].Rule.SourceExtraCIDRs, rules[position].Rule.SourceCountries, rules[position].Rule.SourceNot = nil, nil, false
	}
	if rules != nil {
		plan.Rules = rules
	}
	return sets, nil
}

func sourceSetError(err error) error {
	return &PolicyError{Code: protocol.IssueDestinationPolicyRejected, Err: err}
}

// SourceSetEntries is the number of ranges over all sets, each counted once.
func SourceSetEntries(sets []SourceSet) int {
	n := 0
	for _, set := range sets {
		n += len(set.Prefixes)
	}
	return n
}

// compactPrefixes sorts and drops every entry that an earlier one contains.
func compactPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	out := prefixes[:0]
	for _, prefix := range prefixes {
		if n := len(out); n > 0 && out[n-1].Overlaps(prefix) {
			continue
		}
		out = append(out, prefix)
	}
	return out
}

func prefixKey(prefixes []netip.Prefix) string {
	key := make([]byte, 0, len(prefixes)*6)
	for _, prefix := range prefixes {
		address := prefix.Addr().AsSlice()
		key = append(key, byte(len(address)), byte(prefix.Bits()))
		key = append(key, address...)
	}
	return string(key)
}

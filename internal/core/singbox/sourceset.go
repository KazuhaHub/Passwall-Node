package singbox

import (
	"fmt"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// applySourceSets writes each of the plan's source sets (see
// agentcore.PlanSourceSets) once, as an inline rule set the rules refer to, and
// returns the number of ranges they hold. sing-box needs no file for this, and
// no placeholder of an absent address family: an address that matches nothing in
// a set matches the inverted condition, whatever its family.
func applySourceSets(result *config, plan *agentcore.PolicyPlan, countries []protocol.CountryRanges) (int, error) {
	sets, err := agentcore.PlanSourceSets(plan, countries)
	if err != nil || len(sets) == 0 {
		return 0, err
	}
	written := make([]map[string]any, 0, len(sets))
	for index, set := range sets {
		ranges := make([]string, len(set.Prefixes))
		for i, prefix := range set.Prefixes {
			ranges[i] = prefix.String()
		}
		written = append(written, map[string]any{
			"type": "inline", "tag": sourceSetTag(index),
			"rules": []map[string]any{{"source_ip_cidr": ranges}},
		})
	}
	existing, _ := result.Route["rule_set"].([]map[string]any)
	result.Route["rule_set"] = append(existing, written...)
	return agentcore.SourceSetEntries(sets), nil
}

func sourceSetTag(index int) string { return fmt.Sprintf("psp-src-%d", index) }

// matchSource adds a planned rule's source set to its conditions.
//
// A NEGATED SOURCE IS ITS OWN MEMBER OF AN "AND" RULE, inverted alone.
// "invert" on the rule would negate the inbound and user conditions with it.
// The rule is logical even when there is nothing else to AND with, because the
// egress split and the guard later add an inbound to default rules.
func matchSource(out map[string]any, source *agentcore.SourceRef) map[string]any {
	if source == nil {
		return out
	}
	set := []string{sourceSetTag(source.Set)}
	if !source.Not {
		out["rule_set"] = set
		return out
	}
	var members []map[string]any
	if len(out) > 0 {
		members = append(members, out)
	}
	return map[string]any{
		"type": "logical", "mode": "and",
		"rules": append(members, map[string]any{"rule_set": set, "invert": true}),
	}
}

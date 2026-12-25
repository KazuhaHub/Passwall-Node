package core

import (
	"fmt"
	"slices"
	"strings"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// IssueSourceRuleSpoofable is reported for a listener that carries source rules
// although its clients can choose the source address the core sees. The rules
// are compiled and enforced on that address all the same; they stop an honest
// client only.
const IssueSourceRuleSpoofable = "source_rule_spoofable"

// maxListedRules bounds the rule ids of one issue detail.
const maxListedRules = 100

// SourceRuleIssues reports the source rules that apply to a listener of unfit,
// which gives for each the reason its source address is the client's to set.
// served orders the answer. A plan without source rules reports nothing.
func SourceRuleIssues(plan PolicyPlan, served []protocol.ListenerKey, unfit map[protocol.ListenerKey]string) []ArtifactIssue {
	var issues []ArtifactIssue
	for _, key := range served {
		reason := unfit[key]
		if reason == "" {
			continue
		}
		var rules []string
		for _, planned := range plan.Rules {
			isSource := planned.Source != nil || len(planned.Rule.SourceCIDRs) > 0
			if isSource && (planned.Inbounds == nil || slices.Contains(planned.Inbounds, key)) {
				rules = append(rules, planned.Rule.ID)
			}
		}
		if len(rules) == 0 {
			continue
		}
		listed := strings.Join(rules[:min(len(rules), maxListedRules)], ", ")
		if more := len(rules) - maxListedRules; more > 0 {
			listed += fmt.Sprintf(" and %d more", more)
		}
		issues = append(issues, ArtifactIssue{
			Code: IssueSourceRuleSpoofable, Key: string(key),
			Detail: fmt.Sprintf("source rules %s judge an address the client can set: this listener %s", listed, reason),
		})
	}
	return issues
}

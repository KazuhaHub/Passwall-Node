package xray

import (
	"encoding/json"
	"strings"
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// spoofable is the policy snapshot with lst_1 taking stream as its transport.
func spoofable(t *testing.T, stream string, policy *protocol.DestinationPolicy) agentcore.Snapshot {
	t.Helper()
	snapshot := policySnapshot(t, policy)
	var spec listenerSpec
	if err := json.Unmarshal(snapshot.Listeners[0].Config, &spec); err != nil {
		t.Fatal(err)
	}
	spec.StreamSettings = stream
	snapshot.Listeners[0].Config, _ = json.Marshal(spec)
	return snapshot
}

func spoofIssues(t *testing.T, snapshot agentcore.Snapshot) []agentcore.ArtifactIssue {
	t.Helper()
	_, artifact := compilePolicy(t, snapshot)
	var out []agentcore.ArtifactIssue
	for _, issue := range artifact.Issues {
		if issue.Code == agentcore.IssueSourceRuleSpoofable {
			out = append(out, issue)
		}
	}
	return out
}

// A source rule is still compiled on a listener whose clients can set their
// source address, and the node says so.
func TestASourceRuleOnAListenerThatTakesItsSourceFromTheClientIsReported(t *testing.T) {
	for name, stream := range map[string]string{
		"forwarded for": `{"network":"ws","sockopt":{"trustedXForwardedFor":["X-Forwarded-For"]}}`,
		"proxy header":  `{"sockopt":{"acceptProxyProtocol":true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			issues := spoofIssues(t, spoofable(t, stream, plainSourcePolicy()))
			if len(issues) != 1 || issues[0].Key != "lst_1" || !strings.Contains(issues[0].Detail, "s1, s2") {
				t.Fatalf("issues = %+v", issues)
			}
		})
	}
}

func TestOnlyASourceRuleOnASpoofableListenerIsReported(t *testing.T) {
	const stream = `{"sockopt":{"acceptProxyProtocol":true}}`
	if issues := spoofIssues(t, spoofable(t, "", plainSourcePolicy())); len(issues) != 0 {
		t.Fatalf("clean listener: %+v", issues)
	}
	other := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{{ID: "p1", Action: protocol.RuleBlock, Ports: "25"}}}
	if issues := spoofIssues(t, spoofable(t, stream, other)); len(issues) != 0 {
		t.Fatalf("no source rule: %+v", issues)
	}
	elsewhere := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{
		{ID: "s1", Action: protocol.RuleBlock, SourceExtraCIDRs: []string{"192.0.2.0/24"}, SourceNot: true, Inbounds: []protocol.ListenerKey{"lst_2"}},
	}}
	if issues := spoofIssues(t, spoofable(t, stream, elsewhere)); len(issues) != 0 {
		t.Fatalf("rule of another listener: %+v", issues)
	}
}

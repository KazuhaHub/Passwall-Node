package singbox

import (
	"encoding/json"
	"strings"
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// Every HTTP transport of sing-box takes the source from X-Forwarded-For.
func TestASourceRuleOnAnHTTPTransportIsReported(t *testing.T) {
	spoofIssues := func(stream string, policy *protocol.DestinationPolicy) []agentcore.ArtifactIssue {
		snapshot := policySnapshot(t, policy)
		var spec listenerSpec
		if err := json.Unmarshal(snapshot.Listeners[0].Config, &spec); err != nil {
			t.Fatal(err)
		}
		spec.Protocol, spec.Settings, spec.StreamSettings = "vmess", `{}`, stream
		snapshot.Listeners[0].Config, _ = json.Marshal(spec)
		for i := range snapshot.Clients {
			snapshot.Clients[i].Credentials.UUID = []string{"11111111-1111-1111-1111-111111111111",
				"22222222-2222-2222-2222-222222222222", "33333333-3333-3333-3333-333333333333"}[i]
		}
		_, artifact := compilePolicy(t, snapshot)
		return artifact.Issues
	}
	for name, stream := range map[string]string{
		"ws":          `{"network":"ws","wsSettings":{"path":"/p"}}`,
		"httpupgrade": `{"network":"httpupgrade","httpupgradeSettings":{"path":"/p"}}`,
		"grpc":        `{"network":"grpc","grpcSettings":{"serviceName":"s"}}`,
		"http":        `{"network":"http","httpSettings":{"path":"/p"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			issues := spoofIssues(stream, plainSourcePolicy())
			if len(issues) != 1 || issues[0].Code != agentcore.IssueSourceRuleSpoofable || issues[0].Key != "lst_1" ||
				!strings.Contains(issues[0].Detail, "s1, s2") {
				t.Fatalf("issues = %+v", issues)
			}
		})
	}
	if issues := spoofIssues(`{"network":"tcp"}`, plainSourcePolicy()); len(issues) != 0 {
		t.Fatalf("plain TCP: %+v", issues)
	}
	other := &protocol.DestinationPolicy{Rules: []protocol.DestinationRule{{ID: "p1", Action: protocol.RuleBlock, Ports: "25"}}}
	if issues := spoofIssues(`{"network":"ws"}`, other); len(issues) != 0 {
		t.Fatalf("no source rule: %+v", issues)
	}
}

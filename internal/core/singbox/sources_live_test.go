package singbox

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/KazuhaHub/passwall-node/v4/internal/testutil/policylive"
)

// TestSourceCountriesEnforcedByRealSingBox runs country source rules in a real
// sing-box.
func TestSourceCountriesEnforcedByRealSingBox(t *testing.T) {
	server, serverOK := os.LookupEnv("PSP_TEST_SING_BOX_BIN")
	client, clientOK := os.LookupEnv("PSP_TEST_XRAY_CLIENT_BIN")
	if !serverOK || !clientOK {
		t.Skip("set PSP_TEST_SING_BOX_BIN and PSP_TEST_XRAY_CLIENT_BIN")
	}
	policylive.RunSourceCases(t, client, func(t *testing.T, test policylive.SourceCase, ports [2]int) {
		spec := func(listen string, port int) []byte {
			encoded, err := json.Marshal(listenerSpec{
				Enabled: true, Listen: listen, Port: port, Protocol: "shadowsocks",
				Settings: fmt.Sprintf(`{"method":"2022-blake3-aes-128-gcm","password":%q,"network":"tcp,udp"}`, policylive.ServerKey),
			})
			if err != nil {
				t.Fatal(err)
			}
			return encoded
		}
		artifact, err := (Compiler{
			APIListen: fmt.Sprintf("127.0.0.1:%d", policylive.FreePort(t)), APISecret: testAPISecret,
		}).Compile(context.Background(), policylive.SourceSnapshot(test, spec(test.Listen4(), ports[0]), spec("::1", ports[1])))
		if err != nil {
			t.Fatal(err)
		}
		if len(artifact.Rejected) != 0 {
			t.Fatalf("rejected %v", artifact.Rejected)
		}
		config := artifact.Config
		if test.BlockObserved {
			config = rejectObserved(t, config, "psp-watch-s1")
		}
		process := policylive.Start(t, server, "run", "-c", policylive.WriteFile(t, "server.json", config))
		policylive.WaitListening(t, fmt.Sprintf("127.0.0.1:%d", ports[0]), process)
		policylive.WaitListening(t, fmt.Sprintf("[::1]:%d", ports[1]), process)
		t.Cleanup(func() {
			if t.Failed() {
				t.Logf("sing-box output:\n%s", process.Output())
			}
		})
	})
}

// rejectObserved turns every route to the observe outbound into a reject, so
// that what the rule matched can be seen.
func rejectObserved(t *testing.T, compiled []byte, tag string) []byte {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal(compiled, &config); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range config["route"].(map[string]any)["rules"].([]any) {
		if rule := entry.(map[string]any); rule["outbound"] == tag {
			rule["action"] = "reject"
			delete(rule, "outbound")
			found = true
		}
	}
	if !found {
		t.Fatalf("no route to %s", tag)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

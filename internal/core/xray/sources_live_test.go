package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/process"
	"github.com/KazuhaHub/passwall-node/v4/internal/testutil/policylive"
)

// TestSourceCountriesEnforcedByRealXray runs country source rules in a real
// Xray under the node's own supervisor, so the data file is written, checked
// and found the way it is in production.
func TestSourceCountriesEnforcedByRealXray(t *testing.T) {
	client, ok := os.LookupEnv("PSP_TEST_XRAY_CLIENT_BIN")
	if !ok {
		t.Skip("set PSP_TEST_XRAY_CLIENT_BIN to an Xray binary to use as the client")
	}
	servers := []struct{ name, env, version string }{
		{"26.6.27", "PSP_TEST_XRAY_26627_BIN", ""},
		{"26.7.28", "PSP_TEST_XRAY_26728_BIN", "26.7.28"},
		{"26.9.9", "PSP_TEST_XRAY_2699_BIN", "26.9.9"},
		{"26.11.9", "PSP_TEST_XRAY_26119_BIN", "26.11.9"},
	}
	ran := false
	for _, server := range servers {
		binary, ok := os.LookupEnv(server.env)
		if !ok && server.version == "" {
			binary, ok = os.LookupEnv("PSP_TEST_XRAY_BIN")
		}
		if !ok {
			continue
		}
		ran = true
		t.Run(server.name, func(t *testing.T) {
			t.Parallel()
			policylive.RunSourceCases(t, client, func(t *testing.T, test policylive.SourceCase, ports [2]int) {
				artifact := compileSourceCase(t, server.version, test, ports)
				config := allowLoopback(t, artifact.Config)
				if test.BlockObserved {
					config = blackholeOutbound(t, config, "psp-watch-s1")
				}
				startSupervisedXray(t, binary, rewritten(config, artifact.Assets), ports)
			})

			// The two facts about Xray that the compiler works around. Should
			// either change, these say so.
			t.Run("without a placeholder a negated set admits the other family", func(t *testing.T) {
				t.Parallel()
				control(t, client, binary, server.version, func() ([]byte, []string) {
					v4 := geoIP("S0", []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
					return appendBytesField(nil, 1, v4), []string{"ext:%s:!S0"}
				}, true, true) // the IPv6 source should have been refused
			})
			t.Run("a negated set and a negated CIDR are ORed", func(t *testing.T) {
				t.Parallel()
				control(t, client, binary, server.version, func() ([]byte, []string) {
					set := geoIP("S0", withBothFamilies([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}))
					// ::1 is one of the listed sources and is refused all
					// the same, for not being in the set.
					return appendBytesField(nil, 1, set), []string{"ext:%s:!S0", "!::1/128"}
				}, true, false)
			})
		})
	}
	if !ran {
		t.Skip("set PSP_TEST_XRAY_26627_BIN (or PSP_TEST_XRAY_BIN) to the Xray server binary")
	}
}

func compileSourceCase(t *testing.T, version string, test policylive.SourceCase, ports [2]int) agentcore.Artifact {
	t.Helper()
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
		CoreVersion: version, APIListen: fmt.Sprintf("127.0.0.1:%d", policylive.FreePort(t)),
	}).Compile(context.Background(), policylive.SourceSnapshot(test, spec(test.Listen4(), ports[0]), spec("::1", ports[1])))
	if err != nil {
		t.Fatal(err)
	}
	// Only a plain source_cidrs rule needs no file.
	files := 1
	if len(test.Policy.Rules[0].SourceCIDRs) > 0 {
		files = 0
	}
	if len(artifact.Rejected) != 0 || len(artifact.Assets) != files {
		t.Fatalf("rejected %v, assets %d", artifact.Rejected, len(artifact.Assets))
	}
	return artifact
}

// rewritten is an artifact with the test's configuration in place of the
// compiled one.
func rewritten(config []byte, assets []agentcore.Asset) agentcore.Artifact {
	digest := sha256.Sum256(config)
	return agentcore.Artifact{Config: config, Digest: hex.EncodeToString(digest[:]), Assets: assets}
}

func blackholeOutbound(t *testing.T, compiled []byte, tag string) []byte {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal(compiled, &config); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range config["outbounds"].([]any) {
		if outbound := entry.(map[string]any); outbound["tag"] == tag {
			outbound["protocol"] = "blackhole"
			delete(outbound, "settings")
			found = true
		}
	}
	if !found {
		t.Fatalf("no outbound %s", tag)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func startSupervisedXray(t *testing.T, binary string, artifact agentcore.Artifact, ports [2]int) {
	t.Helper()
	output := &lockedBuffer{}
	supervisor, err := process.NewSupervisor(process.Options{
		Engine: "xray", Version: "live", Binary: binary, StateDir: t.TempDir(), Stdout: output, Stderr: output,
		Commands: func(string) (process.Command, error) {
			return process.Command{
				RunArgs:      func(path string) []string { return []string{"run", "-config", path} },
				ValidateArgs: func(path string) []string { return []string{"run", "-test", "-config", path} },
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("xray output:\n%s", output.String())
		}
	})
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatalf("%v\n%s", err, output.String())
	}
	for _, port := range ports {
		host := "127.0.0.1"
		if port == ports[1] {
			host = "[::1]"
		}
		policylive.WaitListening(t, fmt.Sprintf("%s:%d", host, port), &policylive.Process{})
	}
}

// control runs a hand-built set file and sourceIP list in place of the
// compiled ones of "all but an IPv4 only country". A %s in an entry is the
// file's name.
func control(t *testing.T, client, binary, version string, build func() ([]byte, []string), from4, from6 bool) {
	t.Helper()
	test := policylive.SourceCases(t)[1]
	test.From4, test.From6 = from4, from6
	policylive.RunSourceCase(t, client, test, func(t *testing.T, test policylive.SourceCase, ports [2]int) {
		artifact := compileSourceCase(t, version, test, ports)
		list, entries := build()
		asset := agentcore.NewSourceAsset(list)
		for i := range entries {
			entries[i] = strings.ReplaceAll(entries[i], "%s", asset.Name)
		}
		var config map[string]any
		if err := json.Unmarshal(allowLoopback(t, artifact.Config), &config); err != nil {
			t.Fatal(err)
		}
		replaced := 0
		for _, rule := range config["routing"].(map[string]any)["rules"].([]any) {
			if rule := rule.(map[string]any); rule["ruleTag"] == "psp-s1" {
				rule["sourceIP"] = entries
				replaced++
			}
		}
		if replaced != 1 {
			t.Fatalf("replaced %d rules", replaced)
		}
		encoded, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		startSupervisedXray(t, binary, rewritten(encoded, []agentcore.Asset{asset}), ports)
	})
}

type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(content []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(content)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

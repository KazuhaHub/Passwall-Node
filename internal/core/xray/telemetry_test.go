package xray

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	statesqlite "github.com/KazuhaHub/passwall-node/v4/internal/state/sqlite"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

func TestTelemetryReportsCompleteAppliedEnumerationsAndDurableEpoch(t *testing.T) {
	ctx := context.Background()
	store, err := statesqlite.Open(ctx, filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	listener1, listener2 := protocol.NewListenerKey(1), protocol.NewListenerKey(2)
	client1, client2 := protocol.NewClientKey(3), protocol.NewClientKey(4)
	configBody, _ := json.Marshal(protocol.ConfigBody{Listeners: []protocol.Listener{
		{Key: listener2}, {Key: listener1},
	}})
	rosterBody, _ := json.Marshal(protocol.RosterBody{Clients: []protocol.Client{
		{Key: client2, Subject: protocol.NewSubjectKey(8), Credentials: protocol.Credential{Username: "two@example.invalid"}},
		{Key: client1, Subject: protocol.NewSubjectKey(7), Credentials: protocol.Credential{Username: "one@example.invalid"}},
	}})
	artifact := []byte(`{"inbounds":[{"tag":"psp-lst_1","settings":{"clients":[{"email":"one@example.invalid"}]}}]}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(artifact))
	if err := store.SaveCoreDeployment(ctx, state.CoreDeployment{
		Engine: "xray", Version: "26.6.27", ConfigDigest: digest,
		Artifact: artifact, ConfigBody: configBody, RosterBody: rosterBody, AppliedAtMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
	status := agentcore.Status{
		State: agentcore.ProcessRunning, Engine: "xray", Version: "26.6.27", BinaryPath: "/xray",
		ConfigDigest: digest, StartedAt: time.Unix(10, 0),
	}
	runs := 0
	telemetry, err := NewTelemetry(TelemetryOptions{
		Store: store, Status: func() agentcore.Status { return status },
		RunCommand: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			runs++
			if len(args) > 1 && args[1] == "statsquery" {
				return []byte(`{"stat":[
					{"name":"user>>>one@example.invalid>>>traffic>>>uplink","value":"11"},
					{"name":"user>>>one@example.invalid>>>traffic>>>downlink","value":12},
					{"name":"inbound>>>psp-lst_1>>>traffic>>>uplink","value":"13"},
					{"name":"inbound>>>psp-lst_1>>>traffic>>>downlink","value":14}
				]}`), nil
			}
			return []byte(`{"users":[{"email":"one@example.invalid","ips":[{"ip":"2001:db8::1"},{"ip":"192.0.2.1"}]}]}`), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := telemetry.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	epoch := got.Clients[0].CounterEpoch
	if epoch == 0 {
		t.Fatal("counter epoch is zero")
	}
	want := agentcore.Counters{
		Clients: []agentcore.ClientCounters{
			{Key: client1, Present: true, UpBytes: 11, DownBytes: 12, CounterEpoch: epoch, LiveIPs: []string{"2001:db8::1", "192.0.2.1"}},
			{Key: client2, CounterEpoch: epoch},
		},
		Listeners: []agentcore.ListenerCounters{
			{Key: listener1, Present: true, UpBytes: 13, DownBytes: 14, CounterEpoch: epoch},
			{Key: listener2, CounterEpoch: epoch},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("counters = %#v, want %#v", got, want)
	}
	if runs != 2 {
		t.Fatalf("command runs = %d, want 2", runs)
	}
	got, err = telemetry.Collect(ctx)
	if err != nil || got.Clients[0].CounterEpoch != epoch {
		t.Fatalf("same process epoch = (%d, %v), want %d, nil", got.Clients[0].CounterEpoch, err, epoch)
	}
	// The status of a process can change while it runs; that is not a restart.
	status.LastChangedAt = time.Unix(99, 0)
	got, err = telemetry.Collect(ctx)
	if err != nil || got.Clients[0].CounterEpoch != epoch {
		t.Fatalf("epoch after a status change of the same process = (%d, %v), want %d, nil", got.Clients[0].CounterEpoch, err, epoch)
	}
	status.StartedAt = status.StartedAt.Add(time.Second)
	got, err = telemetry.Collect(ctx)
	if err != nil || got.Clients[0].CounterEpoch != epoch+1 {
		t.Fatalf("new process epoch = (%d, %v), want %d, nil", got.Clients[0].CounterEpoch, err, epoch+1)
	}
}

func TestTelemetryRejectsUnconfirmedProcessBeforeQuery(t *testing.T) {
	ctx := context.Background()
	store, err := statesqlite.Open(ctx, filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	artifact := []byte(`{"inbounds":[]}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(artifact))
	if err := store.SaveCoreDeployment(ctx, state.CoreDeployment{
		Engine: "xray", Version: "26.6.27", ConfigDigest: digest,
		Artifact: artifact, ConfigBody: []byte(`{"listeners":[]}`),
		RosterBody: []byte(`{"clients":[]}`), AppliedAtMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
	telemetry, err := NewTelemetry(TelemetryOptions{
		Store: store,
		Status: func() agentcore.Status {
			return agentcore.Status{State: agentcore.ProcessRunning, Engine: "xray", Version: "26.9.9", BinaryPath: "/xray", ConfigDigest: strings.Repeat("b", 64), StartedAt: time.Unix(1, 0)}
		},
		RunCommand: func(context.Context, string, ...string) ([]byte, error) {
			return nil, errors.New("must not run")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.Collect(ctx); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("error = %v, want confirmed deployment mismatch", err)
	}
}

// The counters are read from whatever core answers on the API port. If the
// core was replaced while the query ran, the answer is the new process's and
// must not be filed under the old one's epoch: added to the old process's last
// sample it would be counted, and then counted again as the new process's own.
func TestTelemetryRejectsASampleTakenAcrossACoreRestart(t *testing.T) {
	ctx := context.Background()
	store, err := statesqlite.Open(ctx, filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	artifact := []byte(`{"inbounds":[]}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(artifact))
	if err := store.SaveCoreDeployment(ctx, state.CoreDeployment{
		Engine: "xray", Version: "26.6.27", ConfigDigest: digest,
		Artifact: artifact, ConfigBody: []byte(`{"listeners":[]}`),
		RosterBody: []byte(`{"clients":[]}`), AppliedAtMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
	status := agentcore.Status{
		State: agentcore.ProcessRunning, Engine: "xray", Version: "26.6.27", BinaryPath: "/xray",
		ConfigDigest: digest, StartedAt: time.Unix(10, 0),
	}
	telemetry, err := NewTelemetry(TelemetryOptions{
		Store: store, Status: func() agentcore.Status { return status },
		RunCommand: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 1 && args[1] == "statsquery" {
				// The same configuration, started again while the query ran.
				status.RestartCount++
				status.StartedAt = time.Unix(11, 0)
				return []byte(`{"stat":[]}`), nil
			}
			return []byte(`{"ips":{}}`), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := telemetry.Collect(ctx); err == nil || !strings.Contains(err.Error(), "restarted") {
		t.Fatalf("error = %v, want a refusal of the sample taken across a restart", err)
	}
	if _, err := telemetry.Collect(ctx); err == nil {
		t.Fatal("every query restarts the core in this test; a second sample was accepted")
	}
}

// Xray's online-IP map is keyed by its own address string, which wraps an
// IPv6 address in brackets. Handed to the store as is, that one entry failed
// the whole counter batch, so no client or listener on the node was metered
// for as long as an IPv6 user stayed online.
func TestDecodeOnlineCanonicalizesXrayAddressForms(t *testing.T) {
	got, err := decodeOnline([]byte(`{"users":[
		{"email":"one@example.invalid","ips":[
			{"ip":"[2409:8a5c:6b0:8650::1]"},
			{"ip":"[2001:db8::2]:443"},
			{"ip":"192.0.2.1:8443"},
			{"ip":"::ffff:192.0.2.9"},
			{"ip":"2001:0db8::3"},
			{"ip":"[::ffff:192.0.2.10]"},
			{"ip":"[::1]"}
		]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"one@example.invalid": {
		"2409:8a5c:6b0:8650::1", "2001:db8::2", "192.0.2.1", "192.0.2.9", "2001:db8::3",
		"192.0.2.10", "::1",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("online IPs = %v, want %v", got, want)
	}
}

// An online IP is an observation, not usage. One the agent cannot read is
// left out; it must never cost the node its traffic counters.
func TestDecodeOnlineSkipsAnAddressItCannotRead(t *testing.T) {
	got, err := decodeOnline([]byte(`{"users":[
		{"email":"one@example.invalid","ips":[{"ip":"not-an-address"},{"ip":""},{"ip":"[192.0.2.7]"},{"ip":"192.0.2.1"}]},
		{"email":"two@example.invalid","ips":[{"ip":"[not-v6]"}]}
	]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{"one@example.invalid": {"192.0.2.1"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("online IPs = %v, want %v", got, want)
	}
}

// End to end through the store: a bracketed IPv6 online user must not stop
// the counter batch from committing.
func TestTelemetryWithBracketedIPv6OnlineUserStillCommitsCounters(t *testing.T) {
	ctx := context.Background()
	store, err := statesqlite.Open(ctx, filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	listener, client := protocol.NewListenerKey(1), protocol.NewClientKey(3)
	configBody, _ := json.Marshal(protocol.ConfigBody{Listeners: []protocol.Listener{{Key: listener}}})
	rosterBody, _ := json.Marshal(protocol.RosterBody{Clients: []protocol.Client{
		{Key: client, Subject: protocol.NewSubjectKey(7), Credentials: protocol.Credential{Username: "one@example.invalid"}},
	}})
	artifact := []byte(`{"inbounds":[{"tag":"psp-lst_1","settings":{"clients":[{"email":"one@example.invalid"}]}}]}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(artifact))
	if err := store.SaveCoreDeployment(ctx, state.CoreDeployment{
		Engine: "xray", Version: "26.6.27", ConfigDigest: digest,
		Artifact: artifact, ConfigBody: configBody, RosterBody: rosterBody, AppliedAtMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureClient(ctx, state.ClientIdentity{Key: client, Subject: protocol.NewSubjectKey(7)}, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureListener(ctx, listener, 1); err != nil {
		t.Fatal(err)
	}
	status := agentcore.Status{
		State: agentcore.ProcessRunning, Engine: "xray", Version: "26.6.27", BinaryPath: "/xray",
		ConfigDigest: digest, StartedAt: time.Unix(10, 0),
	}
	telemetry, err := NewTelemetry(TelemetryOptions{
		Store: store, Status: func() agentcore.Status { return status },
		RunCommand: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 1 && args[1] == "statsquery" {
				return []byte(`{"stat":[
					{"name":"user>>>one@example.invalid>>>traffic>>>uplink","value":11},
					{"name":"user>>>one@example.invalid>>>traffic>>>downlink","value":12},
					{"name":"inbound>>>psp-lst_1>>>traffic>>>uplink","value":13},
					{"name":"inbound>>>psp-lst_1>>>traffic>>>downlink","value":14}
				]}`), nil
			}
			return []byte(`{"users":[{"email":"one@example.invalid","ips":[{"ip":"[2409:8a5c:6b0:8650::1]"}]}]}`), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	counters, err := telemetry.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batch := state.CounterBatch{}
	for _, c := range counters.Clients {
		batch.Clients = append(batch.Clients, state.CounterUpdate{
			Key: c.Key, Present: c.Present, UpBytes: c.UpBytes, DownBytes: c.DownBytes,
			CounterEpoch: c.CounterEpoch, LiveIPs: c.LiveIPs,
		})
	}
	for _, l := range counters.Listeners {
		batch.Listeners = append(batch.Listeners, state.ListenerCounterUpdate{
			Key: l.Key, Present: l.Present, UpBytes: l.UpBytes, DownBytes: l.DownBytes, CounterEpoch: l.CounterEpoch,
		})
	}
	if _, err := store.ApplyCounterBatch(ctx, batch, 2); err != nil {
		t.Fatalf("counter batch with a bracketed IPv6 online user: %v", err)
	}
	persisted, err := store.Client(ctx, client)
	if err != nil {
		t.Fatal(err)
	}
	if persisted.UpBytes != 11 || persisted.DownBytes != 12 ||
		!reflect.DeepEqual(persisted.LiveIPs, []string{"2409:8a5c:6b0:8650::1"}) {
		t.Fatalf("persisted client = up %d down %d IPs %v", persisted.UpBytes, persisted.DownBytes, persisted.LiveIPs)
	}
}

package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

type telemetryFunc func(context.Context) (agentcore.Counters, error)

func (f telemetryFunc) Collect(ctx context.Context) (agentcore.Counters, error) { return f(ctx) }

func TestObservationPersistsOneCoherentSampleAndDerivesGate(t *testing.T) {
	ctx := context.Background()
	store := openAgentTestStore(t)
	clientKey := protocol.NewClientKey(1)
	listenerKey := protocol.NewListenerKey(2)
	if err := store.EnsureClient(ctx, state.ClientIdentity{Key: clientKey, Subject: protocol.NewSubjectKey(3)}, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureListener(ctx, listenerKey, 1); err != nil {
		t.Fatal(err)
	}
	headroom := int64(10)
	if err := store.ApplyQuota(ctx, clientKey, state.QuotaGrant{BaselineBytes: 0, HeadroomBytes: &headroom}, 2); err != nil {
		t.Fatal(err)
	}
	saveObservationDeployment(t, store)
	issues := &recordingIssueSink{}
	service := &ObservationService{
		Telemetry: telemetryFunc(func(context.Context) (agentcore.Counters, error) {
			return agentcore.Counters{
				Clients:   []agentcore.ClientCounters{{Key: clientKey, Present: true, UpBytes: 4, DownBytes: 6, CounterEpoch: 1}},
				Listeners: []agentcore.ListenerCounters{{Key: listenerKey, Present: true, UpBytes: 7, DownBytes: 8, CounterEpoch: 1}},
			}, nil
		}),
		Store: store, Issues: issues,
		Status: func() agentcore.Status { return agentcore.Status{State: agentcore.ProcessRunning, Version: "26.6.27"} },
		Now:    func() time.Time { return time.UnixMilli(10) },
	}
	result, err := service.Observe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Collected || !result.GateChanged || len(issues.issues) != 0 {
		t.Fatalf("observation result=%+v issues=%+v", result, issues.issues)
	}
	client, _ := store.Client(ctx, clientKey)
	listener, _ := store.Listener(ctx, listenerKey)
	if client.Gate != protocol.GateClosed || client.UpBytes != 4 || listener.UpBytes != 7 || client.UpdatedAtMS != 10 || listener.UpdatedAtMS != 10 {
		t.Fatalf("persisted observation client=%+v listener=%+v", client, listener)
	}
}

func TestObservationReportsOneIssuePerFailureEpisode(t *testing.T) {
	ctx := context.Background()
	store := openAgentTestStore(t)
	saveObservationDeployment(t, store)
	issues := &recordingIssueSink{}
	fail := true
	service := &ObservationService{
		Telemetry: telemetryFunc(func(context.Context) (agentcore.Counters, error) {
			if fail {
				return agentcore.Counters{}, fmt.Errorf("API unavailable")
			}
			return agentcore.Counters{}, nil
		}),
		Store: store, Issues: issues,
		Status: func() agentcore.Status {
			return agentcore.Status{State: agentcore.ProcessRunning, Version: "26.6.27", ConfigDigest: "digest", LastChangedAt: time.Unix(1, 0)}
		},
		Now: func() time.Time { return time.UnixMilli(10) },
	}
	for range 2 {
		if _, err := service.Observe(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(issues.issues) != 2 || issues.issues[0].DedupeKey != issues.issues[1].DedupeKey {
		t.Fatalf("same failure episode issues = %+v", issues.issues)
	}
	fail = false
	if _, err := service.Observe(ctx); err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := service.Observe(ctx); err != nil {
		t.Fatal(err)
	}
	if len(issues.issues) != 3 || issues.issues[2].DedupeKey == issues.issues[1].DedupeKey {
		t.Fatalf("new failure episode was not re-keyed: %+v", issues.issues)
	}
}

func saveObservationDeployment(t *testing.T, store state.Store) {
	t.Helper()
	artifact := []byte(`{"inbounds":[]}`)
	digest := fmt.Sprintf("%x", sha256.Sum256(artifact))
	if err := store.SaveCoreDeployment(t.Context(), state.CoreDeployment{
		Engine: "xray", Version: "26.6.27", ConfigDigest: digest, Artifact: artifact,
		ConfigBody: []byte(`{"listeners":[]}`), RosterBody: []byte(`{"clients":[]}`), AppliedAtMS: 1,
	}); err != nil {
		t.Fatal(err)
	}
}

// A core restart is a new process epoch for everything the core counts. Usage
// that is billed, the clients' and listeners', is reported as one counter that
// keeps growing under its first epoch. Transit counters are reported as the
// process counted them: the panel books a new epoch's value in full.
func TestObservationAcrossACoreRestartGrowsUsageAndRestartsTransit(t *testing.T) {
	ctx := context.Background()
	store := openAgentTestStore(t)
	clientKey := protocol.NewClientKey(1)
	listenerKey := protocol.NewListenerKey(2)
	forwardKey := protocol.NewForwardKey(3)
	linkKey := protocol.NewLinkKey(4)
	if err := store.EnsureClient(ctx, state.ClientIdentity{Key: clientKey, Subject: protocol.NewSubjectKey(3)}, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureListener(ctx, listenerKey, 1); err != nil {
		t.Fatal(err)
	}
	saveObservationDeployment(t, store)
	sample := func(epoch uint64, up, down int64) agentcore.Counters {
		return agentcore.Counters{
			Clients:   []agentcore.ClientCounters{{Key: clientKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
			Listeners: []agentcore.ListenerCounters{{Key: listenerKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
			Forwards:  []agentcore.ForwardCounters{{Key: forwardKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
			Links:     []agentcore.LinkCounters{{Key: linkKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
		}
	}
	next := sample(7, 100, 200)
	cache := &ForwardCounterCache{}
	service := &ObservationService{
		Telemetry: telemetryFunc(func(context.Context) (agentcore.Counters, error) { return next, nil }),
		Store:     store, Issues: &recordingIssueSink{}, Forwards: cache,
		Status: func() agentcore.Status { return agentcore.Status{State: agentcore.ProcessRunning, Version: "26.6.27"} },
		Now:    func() time.Time { return time.UnixMilli(10) },
	}
	if _, err := service.Observe(ctx); err != nil {
		t.Fatal(err)
	}
	next = sample(8, 30, 40) // the restarted core counts from zero
	if _, err := service.Observe(ctx); err != nil {
		t.Fatal(err)
	}
	client, _ := store.Client(ctx, clientKey)
	listener, _ := store.Listener(ctx, listenerKey)
	if client.UpBytes != 130 || client.DownBytes != 240 || client.CounterEpoch != 7 ||
		listener.UpBytes != 130 || listener.DownBytes != 240 || listener.CounterEpoch != 7 {
		t.Fatalf("usage after a core restart: client=%+v listener=%+v", client, listener)
	}
	forwards, links := cache.Snapshot(), cache.LinkSnapshot()
	if len(forwards) != 1 || forwards[0].UpBytes != 30 || forwards[0].DownBytes != 40 || forwards[0].CounterEpoch != 8 {
		t.Fatalf("forward counters after a core restart = %+v, want the new process's own under epoch 8", forwards)
	}
	if len(links) != 1 || links[0].UpBytes != 30 || links[0].DownBytes != 40 || links[0].CounterEpoch != 8 {
		t.Fatalf("link counters after a core restart = %+v, want the new process's own under epoch 8", links)
	}
}

// Two callers observe: the sync loop before a full report, and the runtime
// before it replaces the core. Samples must be persisted in the order they
// were taken, or the later, larger one is refused as a rollback. A caller that
// cannot wait gives up on its own deadline without touching the core.
func TestObservationsDoNotOverlap(t *testing.T) {
	store := openAgentTestStore(t)
	saveObservationDeployment(t, store)
	entered, release := make(chan struct{}), make(chan struct{})
	calls := 0
	service := &ObservationService{
		Telemetry: telemetryFunc(func(context.Context) (agentcore.Counters, error) {
			calls++
			if calls == 1 {
				close(entered)
				<-release
			}
			return agentcore.Counters{}, nil
		}),
		Store: store, Issues: &recordingIssueSink{},
		Status: func() agentcore.Status { return agentcore.Status{State: agentcore.ProcessRunning, Version: "26.6.27"} },
		Now:    func() time.Time { return time.UnixMilli(10) },
	}
	first := make(chan error, 1)
	go func() {
		_, err := service.Observe(context.Background())
		first <- err
	}()
	<-entered
	waiting, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := service.Observe(waiting); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("observation that could not wait: error = %v, want its deadline", err)
	}
	if calls != 1 {
		t.Fatalf("the core was sampled %d times while one sample was in flight", calls)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if _, err := service.Observe(context.Background()); err != nil || calls != 2 {
		t.Fatalf("observation after the first finished: calls = %d, err = %v", calls, err)
	}
}

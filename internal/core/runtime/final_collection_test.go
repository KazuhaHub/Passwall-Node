package runtime

import (
	"context"
	"errors"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/install"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

func runningOldCore() *supervisorStub {
	return &supervisorStub{status: agentcore.Status{
		State: agentcore.ProcessRunning, Engine: "xray", Version: "26.6.27", ConfigDigest: "the-digest-of-the-old-config",
	}}
}

func finalCollectionFixture(t *testing.T) (state.Store, protocol.Client, *compilerStub, *installerStub) {
	t.Helper()
	store := openRuntimeStore(t)
	listener := protocol.Listener{Key: protocol.NewListenerKey(1)}
	client := protocol.Client{
		Key: protocol.NewClientKey(2), Subject: protocol.NewSubjectKey(3), Enabled: true,
		Listeners: []protocol.ListenerKey{listener.Key}, Credentials: protocol.Credential{Username: "metered@example.invalid"},
	}
	saveRuntimeBody(t, store, protocol.StreamConfig, protocol.ConfigBody{Listeners: []protocol.Listener{listener}})
	saveRuntimeBody(t, store, protocol.StreamRoster, protocol.RosterBody{Clients: []protocol.Client{client}})
	if err := store.EnsureClient(t.Context(), state.ClientIdentity{Key: client.Key, Subject: client.Subject}, 1); err != nil {
		t.Fatal(err)
	}
	compiler := &compilerStub{artifact: testArtifact(`{"inbounds":[]}`)}
	installer := &installerStub{result: install.Installation{Engine: "xray", Version: "26.6.27", BinaryPath: "/xray"}}
	return store, client, compiler, installer
}

// A core that is about to be replaced takes its counters with it. They are
// read one last time while it still runs, and only when it is really going to
// be stopped.
func TestTheCoreIsSampledOnceBeforeADeploymentReplacesIt(t *testing.T) {
	store, _, compiler, installer := finalCollectionFixture(t)
	supervisor := runningOldCore()
	runtime := newRuntimeForTest(t, store, compiler, installer, supervisor)
	samples, deploysAtSample, installsAtSample := 0, -1, -1
	runtime.SetBeforeStop(func(context.Context) (bool, error) {
		samples++
		deploysAtSample, installsAtSample = supervisor.deployCalls, installer.calls
		return false, nil
	})
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if samples != 1 || deploysAtSample != 0 || supervisor.deployCalls != 1 {
		t.Fatalf("samples = %d (taken after %d deploys), deploys = %d", samples, deploysAtSample, supervisor.deployCalls)
	}
	// Installing a core can mean downloading it. The sample is taken after
	// that, as close to the stop as the runtime gets.
	if installsAtSample != 1 {
		t.Fatalf("the sample was taken after %d installs, want it after the install", installsAtSample)
	}
	// Nothing changed: the running core stays, and nothing is sampled.
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if samples != 1 || supervisor.deployCalls != 1 {
		t.Fatalf("an idle round sampled or deployed: samples = %d, deploys = %d", samples, supervisor.deployCalls)
	}
}

func TestACoreThatIsNotRunningIsNotSampledBeforeADeployment(t *testing.T) {
	store, _, compiler, installer := finalCollectionFixture(t)
	supervisor := &supervisorStub{}
	runtime := newRuntimeForTest(t, store, compiler, installer, supervisor)
	runtime.SetBeforeStop(func(context.Context) (bool, error) {
		t.Fatal("a core that is not running was sampled")
		return false, nil
	})
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if supervisor.deployCalls != 1 {
		t.Fatalf("deploys = %d", supervisor.deployCalls)
	}
}

// The last sample can be the one that takes a client over its quota. The
// deployment that is about to start must already leave that client out: a
// second restart to close the gate would cost every user their connections
// again.
func TestAGateClosedByTheLastSampleIsPartOfTheSameDeployment(t *testing.T) {
	store, client, compiler, installer := finalCollectionFixture(t)
	headroom := int64(100)
	if err := store.ApplyQuota(t.Context(), client.Key, state.QuotaGrant{HeadroomBytes: &headroom}, 2); err != nil {
		t.Fatal(err)
	}
	supervisor := runningOldCore()
	runtime := newRuntimeForTest(t, store, compiler, installer, supervisor)
	samples := 0
	var enabledAtFirstCompile bool
	compiler.during = func() {
		if compiler.calls == 1 {
			enabledAtFirstCompile = compiler.snapshot.Clients[0].Enabled
		}
	}
	runtime.SetBeforeStop(func(ctx context.Context) (bool, error) {
		samples++
		result, err := store.ApplyCounterBatch(ctx, state.CounterBatch{Clients: []state.CounterUpdate{
			{Key: client.Key, Present: true, UpBytes: 60, DownBytes: 40, CounterEpoch: 1},
		}}, 3)
		return result.GateChanged, err
	})
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !enabledAtFirstCompile {
		t.Fatal("the client was already closed before the last sample")
	}
	if samples != 1 || supervisor.deployCalls != 1 {
		t.Fatalf("samples = %d, deploys = %d, want one of each", samples, supervisor.deployCalls)
	}
	if compiler.calls != 2 || compiler.snapshot.Clients[0].Enabled {
		t.Fatalf("compiles = %d, deployed snapshot = %+v, want the closed client compiled out", compiler.calls, compiler.snapshot.Clients)
	}
}

// Telemetry must never be able to hold a deployment back: a sample that fails
// or does not come costs that sample and nothing else.
func TestAFailedOrSlowLastSampleDoesNotStopTheDeployment(t *testing.T) {
	t.Run("error", func(t *testing.T) {
		store, _, compiler, installer := finalCollectionFixture(t)
		supervisor := runningOldCore()
		runtime := newRuntimeForTest(t, store, compiler, installer, supervisor)
		runtime.SetBeforeStop(func(context.Context) (bool, error) {
			return true, errors.New("the core's API did not answer")
		})
		if err := runtime.Converge(t.Context()); err != nil {
			t.Fatal(err)
		}
		if supervisor.deployCalls != 1 || compiler.calls != 1 {
			t.Fatalf("deploys = %d, compiles = %d", supervisor.deployCalls, compiler.calls)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		store, _, compiler, installer := finalCollectionFixture(t)
		supervisor := runningOldCore()
		runtime := newRuntimeForTest(t, store, compiler, installer, supervisor)
		runtime.beforeStopTimeout = 20 * time.Millisecond
		runtime.SetBeforeStop(func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			return false, ctx.Err()
		})
		done := make(chan error, 1)
		go func() { done <- runtime.Converge(context.Background()) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the deployment waited for a sample that never came")
		}
		if supervisor.deployCalls != 1 {
			t.Fatalf("deploys = %d", supervisor.deployCalls)
		}
	})
}

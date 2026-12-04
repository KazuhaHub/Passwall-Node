package process

import (
	"context"
	"math/rand/v2"
	"os"
	"sync/atomic"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

const (
	backoffMin    = 100 * time.Millisecond
	backoffMax    = 400 * time.Millisecond
	backoffStable = time.Minute
)

// backoffHarness replaces the three things that would make a backoff test slow
// or flaky: the wall clock (uptime is measured against it), the restart timer
// (every requested wait is recorded, and fires at once unless held), and the
// jitter source (pinned to its lowest value, so each recorded wait is exactly
// half the nominal delay).
type backoffHarness struct {
	supervisor *Supervisor
	cancel     context.CancelFunc
	done       <-chan error
	waits      chan time.Duration
	hold       atomic.Bool
	offset     atomic.Int64
}

func (h *backoffHarness) advance(d time.Duration) { h.offset.Add(int64(d)) }

func startBackoffHarness(t *testing.T) *backoffHarness {
	t.Helper()
	h := &backoffHarness{waits: make(chan time.Duration, 64)}
	base := time.Now()
	h.supervisor = newTestSupervisorWithOptions(t, func(o *Options) {
		o.RetryMin, o.RetryMax, o.StableAfter = backoffMin, backoffMax, backoffStable
		o.Now = func() time.Time { return base.Add(time.Duration(h.offset.Load())) }
		o.Rand = func(int64) int64 { return 0 }
		o.NewTimer = func(d time.Duration) *time.Timer {
			h.waits <- d
			if h.hold.Load() {
				return time.NewTimer(time.Hour)
			}
			return time.NewTimer(0)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.supervisor.Run(ctx) }()
	select {
	case <-h.supervisor.ready:
	case <-time.After(testProcessTimeout):
		cancel()
		t.Fatal("supervisor did not start")
	}
	h.cancel, h.done = cancel, done
	t.Cleanup(func() { shutdownSupervisor(t, cancel, done) })
	return h
}

// lowest is the wait a nominal delay produces when the jitter source returns 0.
func lowest(nominal time.Duration) time.Duration { return nominal / 2 }

// waitForCore returns the handle of a running core other than previous.
func (h *backoffHarness) waitForCore(t *testing.T, previous int) agentcore.ProcessHandle {
	t.Helper()
	deadline := time.Now().Add(testProcessTimeout)
	for time.Now().Before(deadline) {
		if handle, ok := h.supervisor.ProcessHandle(); ok && handle.PID != previous &&
			h.supervisor.Status().State == agentcore.ProcessRunning {
			return handle
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no running core after pid %d: %+v", previous, h.supervisor.Status())
	return agentcore.ProcessHandle{}
}

func (h *backoffHarness) kill(t *testing.T, handle agentcore.ProcessHandle) {
	t.Helper()
	child, err := os.FindProcess(handle.PID)
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Kill(); err != nil {
		t.Fatal(err)
	}
}

// crash kills the core and returns the wait the supervisor asked for before
// restarting it.
func (h *backoffHarness) crash(t *testing.T, handle agentcore.ProcessHandle) time.Duration {
	t.Helper()
	h.kill(t, handle)
	select {
	case wait := <-h.waits:
		return wait
	case <-time.After(testProcessTimeout):
		t.Fatal("supervisor asked for no restart wait after the core died")
		return 0
	}
}

// A core that survives StartGrace and dies soon after must back off. Resetting
// the delay the moment a start succeeds made every such restart wait RetryMin,
// forever, dropping every connection each time.
func TestRestartBackoffGrowsWhileCoreDiesBeforeStableAfter(t *testing.T) {
	h := startBackoffHarness(t)
	if err := h.supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	handle := h.waitForCore(t, 0)
	for i, nominal := range []time.Duration{backoffMin, 2 * backoffMin, backoffMax, backoffMax, backoffMax} {
		if got, want := h.crash(t, handle), lowest(nominal); got != want {
			t.Fatalf("restart %d waited %v, want %v (nominal %v)", i+1, got, want, nominal)
		}
		handle = h.waitForCore(t, handle.PID)
	}
}

func TestRestartBackoffResetsAfterCoreStaysUpForStableAfter(t *testing.T) {
	h := startBackoffHarness(t)
	if err := h.supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	handle := h.waitForCore(t, 0)
	for i, nominal := range []time.Duration{backoffMin, 2 * backoffMin} {
		if got, want := h.crash(t, handle), lowest(nominal); got != want {
			t.Fatalf("restart %d waited %v, want %v", i+1, got, want)
		}
		handle = h.waitForCore(t, handle.PID)
	}

	// Up for exactly StableAfter counts as stable.
	h.advance(backoffStable)
	if got, want := h.crash(t, handle), lowest(backoffMin); got != want {
		t.Fatalf("restart after a stable run waited %v, want %v", got, want)
	}
	handle = h.waitForCore(t, handle.PID)

	// And the doubling starts over from there rather than staying reset.
	h.advance(backoffStable - time.Nanosecond)
	if got, want := h.crash(t, handle), lowest(2*backoffMin); got != want {
		t.Fatalf("restart after a run just short of stable waited %v, want %v", got, want)
	}
}

// A deployment is the operator's own restart: it must not wait and must not
// count as a crash. A deployment of a DIFFERENT artifact is also a new trial:
// the delay earned by the configuration it replaces says nothing about the new
// one, so one early crash of a freshly fixed core waits RetryMin, not the
// minutes-old maximum the broken configuration had reached.
func TestDeployOfNewArtifactIsImmediateAndStartsBackoffOver(t *testing.T) {
	h := startBackoffHarness(t)
	if err := h.supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	handle := h.waitForCore(t, 0)
	if got, want := h.crash(t, handle), lowest(backoffMin); got != want {
		t.Fatalf("first crash waited %v, want %v", got, want)
	}
	handle = h.waitForCore(t, handle.PID)

	// Second crash: the supervisor is now waiting out 2*RetryMin.
	h.hold.Store(true)
	if got, want := h.crash(t, handle), lowest(2*backoffMin); got != want {
		t.Fatalf("second crash waited %v, want %v", got, want)
	}
	exitsBefore := h.supervisor.Status().UnexpectedExitCount

	applied := make(chan error, 1)
	go func() { applied <- h.supervisor.Apply(t.Context(), testArtifact("good-two")) }()
	select {
	case err := <-applied:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testProcessTimeout):
		t.Fatal("deployment was held behind the restart wait")
	}
	h.hold.Store(false)
	select {
	case wait := <-h.waits:
		t.Fatalf("deployment requested a restart wait of %v", wait)
	default:
	}
	status := h.supervisor.Status()
	if status.State != agentcore.ProcessRunning || status.UnexpectedExitCount != exitsBefore || status.RestartCount != 2 {
		t.Fatalf("deployment disturbed the supervisor accounting: %+v", status)
	}

	handle = h.waitForCore(t, 0)
	if got, want := h.crash(t, handle), lowest(backoffMin); got != want {
		t.Fatalf("crash after deploying a new artifact waited %v, want %v", got, want)
	}
}

// The runtime re-applies the SAME artifact on every sync round while the core
// is degraded. That restart is immediate too, but it must not forgive anything:
// if it did, a crash-looping core would be handed a fresh RetryMin every poll
// and the backoff would never grow.
func TestRedeployOfSameArtifactKeepsTheEarnedBackoff(t *testing.T) {
	h := startBackoffHarness(t)
	if err := h.supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	handle := h.waitForCore(t, 0)
	if got, want := h.crash(t, handle), lowest(backoffMin); got != want {
		t.Fatalf("first crash waited %v, want %v", got, want)
	}
	handle = h.waitForCore(t, handle.PID)

	h.hold.Store(true)
	if got, want := h.crash(t, handle), lowest(2*backoffMin); got != want {
		t.Fatalf("second crash waited %v, want %v", got, want)
	}
	applied := make(chan error, 1)
	go func() { applied <- h.supervisor.Apply(t.Context(), testArtifact("good-one")) }()
	select {
	case err := <-applied:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testProcessTimeout):
		t.Fatal("redeployment was held behind the restart wait")
	}
	h.hold.Store(false)

	// The interrupted wait never elapsed, so the delay is still 2*RetryMin.
	handle = h.waitForCore(t, 0)
	if got, want := h.crash(t, handle), lowest(2*backoffMin); got != want {
		t.Fatalf("crash after redeploying the same artifact waited %v, want %v", got, want)
	}
}

func TestJitterStaysWithinHalfToFullDelay(t *testing.T) {
	const delay = 800 * time.Millisecond
	var asked int64
	low := jitterDelay(delay, func(n int64) int64 { asked = n; return 0 })
	if low != delay/2 || time.Duration(asked) != delay/2 {
		t.Fatalf("lowest jitter = %v from span %v, want %v from %v", low, time.Duration(asked), delay/2, delay/2)
	}
	if high := jitterDelay(delay, func(n int64) int64 { return n - 1 }); high < delay-time.Nanosecond || high >= delay {
		t.Fatalf("highest jitter = %v, want just under %v", high, delay)
	}
	for i := 0; i < 2000; i++ {
		if got := jitterDelay(delay, rand.Int64N); got < delay/2 || got >= delay {
			t.Fatalf("jitter %v outside [%v, %v)", got, delay/2, delay)
		}
	}
	// A delay too small to halve must come back unchanged, not panic in Int64N(0).
	if got := jitterDelay(1, func(int64) int64 { panic("no span to draw from") }); got != 1 {
		t.Fatalf("tiny delay = %v, want 1ns", got)
	}
}

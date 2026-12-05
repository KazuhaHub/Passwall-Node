package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// syncStatusFrom runs one Sync against a server that always answers with the
// given status and Retry-After header (omitted when empty) and returns the error.
func syncStatusFrom(t *testing.T, status int, retryAfter string, now func() time.Time) error {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("decode slots full"))
	}))
	defer server.Close()
	syncer, err := NewHTTPSyncer(server.URL+"/v1/node/sync", HTTPOptions{AllowInsecureHTTP: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	_, err = syncer.Sync(context.Background(), protocol.NodeReport{AgentID: "agent-1", Partial: true, Have: map[string]protocol.StreamState{}})
	if err == nil {
		t.Fatal("expected an error for a non-200 response")
	}
	return err
}

func TestSyncStatusErrorCarriesStatusAndRetryAfter(t *testing.T) {
	err := syncStatusFrom(t, http.StatusServiceUnavailable, "120", nil)
	var statusErr *SyncStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("error %T is not a *SyncStatusError: %v", err, err)
	}
	if statusErr.StatusCode != 503 || statusErr.RetryAfter != 120*time.Second {
		t.Fatalf("status error = %+v", statusErr)
	}
	// The text operators already grep for must not regress.
	if want := "sync response status 503: decode slots full"; !strings.Contains(err.Error(), want) {
		t.Fatalf("error text = %q, want it to contain %q", err.Error(), want)
	}
}

func TestSyncStatusErrorRetryAfterParsing(t *testing.T) {
	base := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	now := func() time.Time { return base }
	for _, tc := range []struct {
		name   string
		header string
		want   time.Duration
	}{
		{"seconds", "7", 7 * time.Second},
		{"http-date", base.Add(90 * time.Second).UTC().Format(http.TimeFormat), 90 * time.Second},
		{"http-date in the past", base.Add(-time.Minute).UTC().Format(http.TimeFormat), 0},
		{"garbage", "soon", 0},
		{"negative", "-5", 0},
		{"zero", "0", 0},
		{"fractional", "1.5", 0},
		{"exponent", "1e3", 0},
		{"empty", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := syncStatusFrom(t, http.StatusTooManyRequests, tc.header, now)
			var statusErr *SyncStatusError
			if !errors.As(err, &statusErr) {
				t.Fatalf("error %T is not a *SyncStatusError", err)
			}
			if statusErr.StatusCode != 429 || statusErr.RetryAfter != tc.want {
				t.Fatalf("status error = %+v, want RetryAfter %s", statusErr, tc.want)
			}
		})
	}
}

// scheduleAfterFailure runs a Runner whose first sync fails with err and
// returns the delay it scheduled before the next attempt. Timers are faked, so
// nothing sleeps; rand is the injected jitter source.
func scheduleAfterFailure(t *testing.T, err error, rand float64) time.Duration {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := openAgentTestStore(t)
	synchronizer := Synchronizer{
		Reports: ReportBuilder{AgentID: "agent-1", Store: store}, Store: store,
		Syncer: syncerFunc(func(context.Context, protocol.NodeReport) (protocol.SyncResponse, error) {
			return protocol.SyncResponse{}, err
		}),
		Processor: processorFunc(func(context.Context, protocol.SyncResponse) (ProcessResult, error) {
			return ProcessResult{}, nil
		}),
	}
	runner, newErr := NewRunner(synchronizer, RunnerOptions{})
	if newErr != nil {
		t.Fatal(newErr)
	}
	runner.random = func() float64 { return rand }
	var scheduled []time.Duration
	runner.newTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		scheduled = append(scheduled, d)
		cancel() // one scheduled wait is all the test needs
		return make(chan time.Time), func() bool { return true }
	}
	if runErr := runner.Run(ctx); runErr != nil {
		t.Fatal(runErr)
	}
	if len(scheduled) != 1 {
		t.Fatalf("scheduled waits = %v, want exactly one", scheduled)
	}
	return scheduled[0]
}

func statusFailure(code int, retryAfter time.Duration) error {
	return fmt.Errorf("outer: %w", &SyncStatusError{StatusCode: code, RetryAfter: retryAfter, Detail: "busy"})
}

func TestRunnerHonoursRetryAfter(t *testing.T) {
	for _, rand := range []float64{0, 0.5, 0.999999} {
		got := scheduleAfterFailure(t, statusFailure(503, 30*time.Second), rand)
		if got < 30*time.Second || got > 33*time.Second {
			t.Fatalf("rand %v: Retry-After 30s scheduled %s, want [30s,33s]", rand, got)
		}
	}
	// The jitter is spread, not constant.
	lo := scheduleAfterFailure(t, statusFailure(503, 30*time.Second), 0)
	hi := scheduleAfterFailure(t, statusFailure(503, 30*time.Second), 0.9)
	if lo == hi {
		t.Fatalf("jitter did not vary the delay: %s", lo)
	}
}

func TestRunnerCapsRetryAfter(t *testing.T) {
	if maxRetryAfter != time.Minute {
		t.Fatalf("maxRetryAfter = %s, want 1m", maxRetryAfter)
	}
	for _, rand := range []float64{0, 0.999999} {
		got := scheduleAfterFailure(t, statusFailure(503, 99999*time.Second), rand)
		if got < 60*time.Second || got > 66*time.Second {
			t.Fatalf("rand %v: huge Retry-After scheduled %s, want [60s,66s]", rand, got)
		}
	}
}

func TestRunnerKeepsBackoffWithoutUsableRetryAfter(t *testing.T) {
	// First failure: the unchanged backoff is [500ms,1s].
	for name, err := range map[string]error{
		"429 without header": statusFailure(429, 0),
		"500 without header": statusFailure(500, 0),
		"network error":      fmt.Errorf("send sync request: %w", errors.New("connection refused")),
	} {
		for _, rand := range []float64{0, 0.999999} {
			got := scheduleAfterFailure(t, err, rand)
			if got < 500*time.Millisecond || got > time.Second {
				t.Fatalf("%s (rand %v): delay %s, want the unchanged [500ms,1s] backoff", name, rand, got)
			}
		}
	}
}

func TestRunnerRetryAfterShorterThanBackoffDoesNotShortenIt(t *testing.T) {
	// A server value below the local backoff must never make the agent retry
	// sooner than it would have anyway.
	got := scheduleAfterFailure(t, statusFailure(503, 100*time.Millisecond), 0)
	if got < 500*time.Millisecond {
		t.Fatalf("delay %s is below the local backoff floor", got)
	}
}

func TestRunnerSteadyStateWaitIsExactlyWhatThePanelAsked(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := openAgentTestStore(t)
	synchronizer := Synchronizer{
		Reports: ReportBuilder{AgentID: "agent-1", Store: store}, Store: store,
		Syncer: syncerFunc(func(context.Context, protocol.NodeReport) (protocol.SyncResponse, error) {
			return protocol.SyncResponse{Envelope: protocol.Envelope{NextPollSeconds: 30, FullReportSeconds: 60}}, nil
		}),
		Processor: processorFunc(func(context.Context, protocol.SyncResponse) (ProcessResult, error) {
			return ProcessResult{}, nil
		}),
	}
	runner, err := NewRunner(synchronizer, RunnerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	runner.random = func() float64 { return 0.9 }
	var scheduled []time.Duration
	runner.newTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		scheduled = append(scheduled, d)
		c := make(chan time.Time, 1)
		c <- time.Time{}
		if len(scheduled) == 3 {
			cancel()
		}
		return c, func() bool { return true }
	}
	if err := runner.Run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, d := range scheduled {
		if d != 30*time.Second {
			t.Fatalf("healthy wait = %s, want exactly 30s (the panel judges coverage against the exact period)", d)
		}
	}
}

func TestWakeEndsARetryAfterWait(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := openAgentTestStore(t)
	calls := 0
	synchronizer := Synchronizer{
		Reports: ReportBuilder{AgentID: "agent-1", Store: store}, Store: store,
		Syncer: syncerFunc(func(context.Context, protocol.NodeReport) (protocol.SyncResponse, error) {
			calls++
			if calls == 1 {
				return protocol.SyncResponse{}, statusFailure(503, 30*time.Second)
			}
			return protocol.SyncResponse{}, nil
		}),
		Processor: processorFunc(func(context.Context, protocol.SyncResponse) (ProcessResult, error) {
			cancel()
			return ProcessResult{}, nil
		}),
	}
	runner, err := NewRunner(synchronizer, RunnerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var scheduled []time.Duration
	runner.newTimer = func(d time.Duration) (<-chan time.Time, func() bool) {
		scheduled = append(scheduled, d)
		runner.Wake() // a task result became ready during the wait
		return make(chan time.Time), func() bool { return true }
	}
	if err := runner.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(scheduled) == 0 || scheduled[0] < 30*time.Second {
		t.Fatalf("calls = %d, scheduled = %v; want the wake to cut the Retry-After wait and retry at once", calls, scheduled)
	}
}

// A gzip request the panel refuses is resent plain; the Retry-After that
// matters is the one on that final answer, not on the refused first attempt.
func TestSyncStatusErrorUsesTheFinalResponseAfterPlainResend(t *testing.T) {
	var mu sync.Mutex
	var encodings []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		call := len(encodings)
		encodings = append(encodings, r.Header.Get("Content-Encoding"))
		mu.Unlock()
		switch call {
		case 0: // plain round that teaches the agent the panel takes gzip
			w.Header().Set("Accept-Encoding", "gzip")
			_, _ = io.WriteString(w, `{}`)
		case 1: // gzip refused
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(http.StatusBadRequest)
		default: // plain resend, overloaded
			w.Header().Set("Retry-After", "45")
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer server.Close()
	syncer, err := NewHTTPSyncer(server.URL+"/v1/node/sync", HTTPOptions{AllowInsecureHTTP: true, SyncGzip: true})
	if err != nil {
		t.Fatal(err)
	}
	report := protocol.NodeReport{AgentID: "agent-1", Partial: true}
	if _, err := syncer.Sync(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	_, err = syncer.Sync(context.Background(), report)
	var statusErr *SyncStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("error %T is not a *SyncStatusError: %v", err, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(encodings) != 3 || encodings[1] != "gzip" || encodings[2] != "" {
		t.Fatalf("request encodings = %q, want plain, gzip, plain", encodings)
	}
	if statusErr.StatusCode != 503 || statusErr.RetryAfter != 45*time.Second {
		t.Fatalf("status error = %+v, want 503 with the plain resend's 45s", statusErr)
	}
}

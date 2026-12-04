package agent

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"time"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

const (
	defaultPollInterval = time.Duration(protocol.DefaultNextPollSeconds) * time.Second
	maxFailureBackoff   = 30 * time.Second
	// maxRetryAfter bounds how long a panel-supplied Retry-After may park a
	// node. It stays below the panel's offline window (3 polls, 90 s at the
	// default 30 s poll), so a node told to back off is not shown as offline.
	// Sync rounds are also what drive local quota-gate enforcement (Observe,
	// GateChanged, Converge), so the loop must not go quiet for long: a bad or
	// hostile header must not delay gating either.
	maxRetryAfter = time.Minute
	// jitterFraction is the share of a Retry-After wait added as random spread,
	// so agents handed the same value do not all return in the same instant.
	jitterFraction = 0.10
)

// Runner owns the steady-state cadence. Wake is buffered and coalescing: ten
// issues generated together need one immediate report, not ten round trips.
type Runner struct {
	synchronizer Synchronizer
	wake         chan struct{}
	now          func() time.Time
	onError      func(error)
	// random yields [0,1) and newTimer starts a wait (returning its channel and
	// a stop func); both are injectable so tests neither sleep nor depend on
	// real randomness.
	random   func() float64
	newTimer func(time.Duration) (<-chan time.Time, func() bool)
}

type RunnerOptions struct {
	OnError func(error)
}

func NewRunner(synchronizer Synchronizer, options RunnerOptions) (*Runner, error) {
	if synchronizer.Syncer == nil || synchronizer.Store == nil || synchronizer.Processor == nil {
		return nil, fmt.Errorf("syncer, store, and response processor are required")
	}
	onError := options.OnError
	if onError == nil {
		onError = func(error) {}
	}
	return &Runner{
		synchronizer: synchronizer,
		wake:         make(chan struct{}, 1),
		now:          time.Now,
		onError:      onError,
		random:       rand.Float64,
		newTimer: func(d time.Duration) (<-chan time.Time, func() bool) {
			timer := time.NewTimer(d)
			return timer.C, timer.Stop
		},
	}, nil
}

// Wake requests an event-driven partial report. It never blocks the producer.
func (r *Runner) Wake() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *Runner) Run(ctx context.Context) error {
	var (
		lastEnvelope protocol.Envelope
		lastFull     time.Time
		failures     int
		delay        time.Duration
	)
	for {
		if delay > 0 {
			fired, stop := r.newTimer(delay)
			select {
			case <-ctx.Done():
				stop()
				return nil
			case <-r.wake:
				// A wake (a task result is ready) ends ANY wait early, a
				// Retry-After wait included, exactly as it always ended the
				// failure backoff.
				stop()
			case <-fired:
			}
		}

		now := r.now()
		since := int(^uint(0) >> 1)
		if !lastFull.IsZero() {
			since = int(now.Sub(lastFull) / time.Second)
		}
		// Events shorten the wait, not the full-report cadence. A steady stream
		// of immediate receipts must not starve due enumerations or override an
		// explicit full-report request from the previous control envelope.
		partial := !protocol.ShouldSendFull(lastEnvelope, since)
		// The telemetry decision is made from the PREVIOUS envelope, which is the
		// only one that has arrived. It rides on either report shape, so it is
		// resolved separately from partial and passed alongside it.
		includeHost := r.synchronizer.Host != nil && r.synchronizer.Host.Due(lastEnvelope, now)
		result, err := r.synchronizer.SyncOnce(ctx, partial, includeHost)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			r.onError(err)
			failures++
			delay = r.failureDelay(err, failures)
			continue
		}
		failures = 0
		lastEnvelope = result.Envelope
		if result.ReportWasFull {
			lastFull = now
		}
		if result.ReportImmediately {
			delay = 0
			continue
		}
		// Exactly what the panel asked for: it judges other agents' coverage
		// against the exact full-report period, so a lengthened poll would make
		// its "stale" tag flap.
		delay = pollInterval(result.Envelope.NextPollSeconds)
	}
}

func pollInterval(seconds int) time.Duration {
	if seconds <= 0 {
		return defaultPollInterval
	}
	return time.Duration(seconds) * time.Second
}

func failureBackoff(failures int) time.Duration {
	if failures < 1 {
		failures = 1
	}
	shift := failures - 1
	if shift > 5 {
		shift = 5
	}
	ceiling := time.Second * time.Duration(1<<shift)
	if ceiling > maxFailureBackoff {
		ceiling = maxFailureBackoff
	}
	// Equal jitter: [ceiling/2, ceiling). It prevents a fleet-wide reconnect
	// stampede while retaining a non-zero lower bound under a hard outage.
	half := ceiling / 2
	span := ceiling - half
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(span)))
	if err != nil {
		return ceiling
	}
	return half + time.Duration(n.Int64())
}

// failureDelay is the wait after a failed round. The local backoff is always
// computed (it is what network errors and header-less statuses get, unchanged);
// when the panel asked for a longer pause the larger of the two wins, capped by
// maxRetryAfter, with up to jitterFraction added so agents handed the same
// Retry-After do not all come back in the same instant.
func (r *Runner) failureDelay(err error, failures int) time.Duration {
	backoff := failureBackoff(failures)
	var statusErr *SyncStatusError
	if !errors.As(err, &statusErr) || statusErr.RetryAfter <= 0 {
		return backoff
	}
	asked := min(statusErr.RetryAfter, maxRetryAfter)
	if asked <= backoff {
		return backoff
	}
	return asked + time.Duration(float64(asked)*jitterFraction*r.random())
}

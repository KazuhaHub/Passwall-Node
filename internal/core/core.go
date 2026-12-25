// Package core defines the production boundary between the agent state
// machine and a concrete proxy core.
package core

import (
	"context"
	"fmt"
	"time"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// Snapshot is one complete, immutable desired runtime. A compiler receives a
// closed listener/client join rather than an imperative sequence, so one sync
// round produces at most one core transition.
type Snapshot struct {
	Listeners []protocol.Listener
	Clients   []protocol.Client
	Now       time.Time
	// DestinationPolicy is the destination rule set from the config stream. It
	// is not called Policy because the Xray configuration already has a Policy
	// section (levels and statistics) that it must not be confused with.
	DestinationPolicy *protocol.DestinationPolicy
	// Transit is what this node relays for other servers. Nil relays nothing,
	// and a compiler must then produce exactly what it produced before
	// transit existed.
	Transit *protocol.Transit
}

// Artifact is a validated, content-addressed core configuration. Digest is a
// lowercase SHA-256 hex digest of Config and never includes wall-clock data.
type Artifact struct {
	Config []byte
	Digest string
	// Assets are the files Config references, which must be beside it wherever
	// it is checked or run. Config names them by their content, so Digest
	// covers them too.
	Assets []Asset
	// Issues are conditions the compile found that do not stop the deployment
	// but that the operator must be told about. They are not part of Config or
	// Digest.
	Issues []ArtifactIssue
	// Rejected are objects the compile left OUT and the deployment goes ahead
	// without: each is reported to the panel as rejected, and nothing else is
	// affected. An error from Compile, by contrast, deploys nothing.
	Rejected []*ObjectError
}

// IssueRoutePolicyApproximate is reported when a policy rule could not be
// intersected exactly with a route rule on Xray: an allow or report-only copy
// would match more than it should, so it was left out of that route's segment
// (fail closed); a block copy is kept as the superset it is.
const IssueRoutePolicyApproximate = "route_policy_approximate"

// ArtifactIssue is one such condition. Key names the object it is about (a
// listener), Detail names the rule and route ids.
type ArtifactIssue struct {
	Code   string
	Key    string
	Detail string
}

// Compiler is pure apart from context cancellation. Implementations translate
// a core-neutral protocol snapshot into one concrete core's configuration.
type Compiler interface {
	Compile(context.Context, Snapshot) (Artifact, error)
}

// ProcessState is the supervisor's observed child-process state.
type ProcessState string

const (
	ProcessStopped  ProcessState = "stopped"
	ProcessStarting ProcessState = "starting"
	ProcessRunning  ProcessState = "running"
	ProcessDegraded ProcessState = "degraded"
)

type Status struct {
	State        ProcessState
	Engine       string
	Version      string
	BinaryPath   string
	ConfigDigest string
	RestartCount uint64
	// Unexpected exits are health evidence; RestartCount also includes normal
	// configuration replacements and must remain available for traffic epochs.
	UnexpectedExitCount  uint64
	LastUnexpectedExitAt time.Time
	LastUnexpectedExit   string
	LastError            string
	LastChangedAt        time.Time
	// StartedAt is when the current core process was launched. It moves only
	// with a launch, never with a status change, which is what lets it tell
	// one process from the next: counters are kept per process, and a status
	// change mistaken for a restart would count a process twice.
	StartedAt time.Time
}

// Deployment binds one compiled artifact to the exact immutable core binary
// that must execute it. Keeping the pair together prevents a version switch
// from validating with one binary and starting another.
type Deployment struct {
	Artifact   Artifact
	Engine     string
	BinaryPath string
	Version    string
}

// ObjectError identifies one desired object that a core compiler cannot
// represent. Code is stable protocol data; Err remains the diagnostic cause.
type ObjectError struct {
	Stream string
	Key    string
	Code   string
	Err    error
	// Related names further objects of the same stream that the same cause
	// rejects (an SNI front and everything it fronts). Key stays the one the
	// message is about.
	Related []string
}

// Names reports whether the error is attributed to the object: as Key, or as
// one of Related.
func (e *ObjectError) Names(stream, key string) bool {
	if e == nil || e.Stream != stream {
		return false
	}
	if e.Key == key {
		return true
	}
	for _, related := range e.Related {
		if related == key {
			return true
		}
	}
	return false
}

func (e *ObjectError) Error() string {
	if e == nil {
		return "core object error"
	}
	return fmt.Sprintf("core compile %s %s: %v", e.Stream, e.Key, e.Err)
}

func (e *ObjectError) Unwrap() error { return e.Err }

// Supervisor validates, installs, starts, monitors and rolls back one core
// process. Apply must be content-idempotent: applying an already-running digest
// performs no restart.
type Supervisor interface {
	Run(context.Context) error
	Apply(context.Context, Artifact) error
	Deploy(context.Context, Deployment) error
	// Validate runs the core's own check on a candidate without deploying it,
	// leaving the running core and the status untouched.
	Validate(context.Context, Deployment) error
	// EnsureAssets puts back the files of the configuration the core is to run,
	// where they are lost or damaged, without touching the core.
	EnsureAssets(context.Context) error
	Status() Status
	// ProcessHandle reports the identity of the core currently running under
	// this supervisor. False means no core is running — a business state that a
	// collector reports as stopped, never as an unreadable process.
	//
	// It is on the interface rather than inferred from Status because a handle
	// has to come from whoever STARTED the child: only the supervisor knows
	// which process is the core, and a collector that went looking for a PID by
	// itself would be reading an arbitrary process.
	ProcessHandle() (ProcessHandle, bool)
}

// ProcessHandle is a VERIFIABLE reference to the core process a supervisor
// started.
//
// A BARE PID WOULD NOT BE ENOUGH, and that is why this is a type rather than an
// int. The kernel recycles PIDs — the core is spawned as its own process-group
// leader, so its number is available for reuse the moment it dies — and a
// collector holding only a number can read a DIFFERENT process's counters and
// report them as the core's. The supervisor therefore records the kernel's
// per-process start time at spawn, and the collector re-reads it from the same
// file it takes the counters from. A disagreement means the PID was reused, and
// the sample is discarded rather than attributed.
//
// StartTicks is zero on a platform that cannot supply it or when the read
// failed. ZERO MEANS UNVERIFIABLE, NOT MATCHING: a collector must discard the
// core section rather than trust a handle it cannot check. That is the same rule
// as everywhere else in host telemetry — an unreadable value is reported as
// unavailable, never as a plausible-looking number.
type ProcessHandle struct {
	PID        int
	StartTicks uint64
}

// Verifiable reports whether the handle carries an identity a collector can
// re-check before consuming any of the process's counters.
func (h ProcessHandle) Verifiable() bool { return h.PID > 0 && h.StartTicks > 0 }

// Counters are the core's current cumulative observations. Epoch changes when
// the core's counter namespace is reset, such as after a process replacement.
type Counters struct {
	Clients   []ClientCounters
	Listeners []ListenerCounters
	// Forwards and Links are transit traffic. An engine that cannot
	// attribute it leaves them empty; absence is "not measured", never zero.
	Forwards []ForwardCounters
	Links    []LinkCounters
}

type LinkCounters struct {
	Key          protocol.LinkKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
}

type ForwardCounters struct {
	Key          protocol.ForwardKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
}

type ClientCounters struct {
	Key          protocol.ClientKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
	LiveIPs      []string
}

type ListenerCounters struct {
	Key          protocol.ListenerKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
}

// TransitTagPrefix starts the core tag of every transit object. It is not
// "psp-": that prefix means "a listener key follows" to every parser of a
// compiled artifact, and a forward is not a listener.
const TransitTagPrefix = "transit-"

// ForwardTag is the core inbound tag of a forward.
func ForwardTag(key protocol.ForwardKey) string { return TransitTagPrefix + string(key) }

// Telemetry is deliberately read-only. It cannot mutate desired state or core
// lifecycle, which keeps observation from becoming a second control plane.
type Telemetry interface {
	Collect(context.Context) (Counters, error)
}

// Package state defines the agent's durable-state boundary.
//
// The protocol package is public wire surface. These types are deliberately
// internal: changing the local database must not accidentally change the wire
// contract, and changing the wire contract must not silently migrate a disk.
package state

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KazuhaHub/passwall-protocol/protocol"
)

var (
	ErrNotFound             = errors.New("state not found")
	ErrStaleVersion         = errors.New("stale stream version")
	ErrVersionConflict      = errors.New("stream version has different content")
	ErrCounterRollback      = errors.New("counter moved backwards without a new epoch")
	ErrCoreTrafficGap       = errors.New("core traffic stream has an unrecoverable event gap")
	ErrInvalidState         = errors.New("invalid durable state")
	ErrTaskIdentityConflict = errors.New("task id was reused with different input")
	ErrTaskTerminalConflict = errors.New("task terminal result is immutable")
)

type TaskIdentityConflictError struct {
	ID          string
	InputSHA256 string
}

func (e *TaskIdentityConflictError) Error() string {
	return fmt.Sprintf("%s: %s", ErrTaskIdentityConflict, e.ID)
}

func (e *TaskIdentityConflictError) Unwrap() error { return ErrTaskIdentityConflict }

// TaskState is the durable execution state. A task is claimed by committing
// received -> running before its handler is called. A process death therefore
// leaves explicit recovery work rather than silently executing the task again.
type TaskState string

const (
	TaskReceived      TaskState = "received"
	TaskRunning       TaskState = "running"
	TaskSucceeded     TaskState = "succeeded"
	TaskFailed        TaskState = "failed"
	TaskIndeterminate TaskState = "indeterminate"
)

func (s TaskState) Terminal() bool {
	return s == TaskSucceeded || s == TaskFailed || s == TaskIndeterminate
}

// TaskExecution is the local journal row. Result delivery is tracked through
// the transactional report outbox and mirrored by ResultDelivered for audit.
type TaskExecution struct {
	ID          string
	Kind        string
	Args        []byte
	InputSHA256 string
	NotAfterMS  int64
	// ClaimToken is a fresh per-claim capability. A release may only undo the
	// exact claim that has not entered Execute; a stale owner cannot undo a
	// later running claim with the same timestamp and task identity.
	ClaimToken      string
	State           TaskState
	Result          []byte
	ErrorCode       string
	Error           string
	ReceivedAtMS    int64
	StartedAtMS     int64
	FinishedAtMS    int64
	ResultDelivered bool
}

// TaskAcceptance summarises effects of accepting one response task batch.
type TaskAcceptance struct {
	WorkAvailable   bool
	ResultAvailable bool
	// ReplayFenced tasks have no local execution journal. Their authorization
	// could not be proven, so callers report an Issue, not a fabricated result.
	ReplayFenced []protocol.Task
}

// TaskTimeBounds bounds current control-plane time. Upper < NotAfterMS proves
// start authorization; Lower >= NotAfterMS proves expiration. An overlapping
// interval proves neither. The clock provider owns freshness and elapsed-time
// advancement; this type never converts local wall time into authorization.
type TaskTimeBounds struct {
	LowerMS int64
	UpperMS int64
}

func (b TaskTimeBounds) Validate() error {
	if b.LowerMS <= 0 || b.UpperMS <= 0 || b.LowerMS > b.UpperMS {
		return fmt.Errorf("%w: task time bounds must be positive and ordered", ErrInvalidState)
	}
	return nil
}

type TaskStartClock interface {
	TaskTimeBounds() (TaskTimeBounds, error)
}

// StreamDocument is one received and durably accepted protocol segment.
// Body is canonical JSON for the segment body, not the whole response.
type StreamDocument struct {
	Stream       string
	Version      protocol.Version
	ETag         protocol.ETag
	Body         []byte
	AcceptedAtMS int64
}

// ClientIdentity is the minimum durable materialisation of a roster client.
// A client remains materialised when its listener intersection is empty.
type ClientIdentity struct {
	Key     protocol.ClientKey
	Subject protocol.SubjectKey
}

// ClientRuntime is the locally-owned observation and quota-gate state for one
// materialised client row.
type ClientRuntime struct {
	ClientIdentity
	Present bool
	// UpBytes and DownBytes are cumulative across core processes: a core
	// restart does not reset them. CounterEpoch is the epoch they are reported
	// under, fixed at the row's first sample.
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
	// RawUpBytes and RawDownBytes are the last sample read from the core
	// process ProcessEpoch names. They are local bookkeeping, never reported.
	// ProcessFinished says that sample is the process's final total.
	RawUpBytes              int64
	RawDownBytes            int64
	ProcessEpoch            uint64
	ProcessFinished         bool
	LiveIPs                 []string
	Gate                    protocol.GateState
	BaselineBytes           *int64
	HeadroomBytes           *int64
	PeriodEndsAtMS          int64
	NextPeriodHeadroomBytes *int64
	// QuotaFingerprint identifies the last directive entry applied for this
	// client. It survives local scheduled rollover so an unchanged PSP
	// document cannot resurrect the superseded current-period grant.
	QuotaFingerprint string
	UpdatedAtMS      int64
}

// QuotaGrant is an explicit directive. A nil HeadroomBytes means
// unconfigured; callers represent a missing directive by not calling
// ApplyQuota, which preserves the last-known grant without a TTL.
type QuotaGrant struct {
	BaselineBytes           int64
	HeadroomBytes           *int64
	PeriodEndsAtMS          int64
	NextPeriodHeadroomBytes *int64
}

// CounterUpdate is a raw cumulative observation from one core process, which
// counts from zero when it starts. CounterEpoch names that process; the store
// adds what the sample grew by to the row's own cumulative counter. Gate is not
// an input: the store derives it from the persisted grant and the new counter
// so callers cannot report a gate that disagrees with enforcement state.
type CounterUpdate struct {
	Key          protocol.ClientKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
	LiveIPs      []string
}

// ListenerRuntime is the locally-owned cumulative observation for one
// materialised listener. Listener identity comes from the config document;
// counters are cumulative across core processes, like a client's.
type ListenerRuntime struct {
	Key          protocol.ListenerKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
	RawUpBytes   int64
	RawDownBytes int64
	ProcessEpoch uint64
	// ProcessFinished: see ClientRuntime.
	ProcessFinished bool
	UpdatedAtMS     int64
}

type ListenerCounterUpdate struct {
	Key          protocol.ListenerKey
	Present      bool
	UpBytes      int64
	DownBytes    int64
	CounterEpoch uint64
}

// CounterBatch is one coherent observation instant. Implementations must
// persist every client/listener row and every derived quota gate in one
// transaction or persist none of them.
type CounterBatch struct {
	Clients   []CounterUpdate
	Listeners []ListenerCounterUpdate
}

type CounterBatchResult struct {
	GateChanged bool
}

// CoreTrafficEvent is one connection-ledger mutation emitted by a streaming
// core telemetry API. Absolute events are idempotent snapshots; delta events
// are accepted only after the connection identity has been observed.
//
// Two shapes are valid. A user event names a client, a listener and a source
// IP, and may name EgressLink when the connection left through a link; its
// bytes are the client's and the listener's, and also the link's. A transit
// event names only Transit, a "fwd_N" or "lnk_N" key, for a connection a
// forward or an incoming link relayed; it has no user, so its bytes are that
// transit object's alone. EgressLink is not stored per connection: the stream
// supplies it on every event of the connection.
type CoreTrafficEvent struct {
	ConnectionID string
	ClientKey    protocol.ClientKey
	ListenerKey  protocol.ListenerKey
	SourceIP     string
	Transit      string
	EgressLink   protocol.LinkKey
	Absolute     bool
	UpBytes      int64
	DownBytes    int64
	Closed       bool
	ClosedAtMS   int64
}

type CoreTrafficValue struct {
	UpBytes   int64
	DownBytes int64
	LiveIPs   []string
}

type CoreTrafficSnapshot struct {
	Ready     bool
	Clients   map[protocol.ClientKey]CoreTrafficValue
	Listeners map[protocol.ListenerKey]CoreTrafficValue
	Forwards  map[protocol.ForwardKey]CoreTrafficValue
	Links     map[protocol.LinkKey]CoreTrafficValue
}

// CoreDeployment is the exact desired snapshot last confirmed running. It is
// distinct from received stream documents: those advance before convergence
// and may describe a candidate that compilation or process startup rejected.
type CoreDeployment struct {
	Engine       string
	Version      string
	ConfigDigest string
	Artifact     []byte
	ConfigBody   []byte
	RosterBody   []byte
	AppliedAtMS  int64
}

// OutboxBatch is an at-least-once report payload plus the local row ids to
// acknowledge after the sync response has been received successfully.
type OutboxBatch struct {
	IDs         []int64
	Issues      []protocol.Issue
	TaskResults []protocol.TaskResult
}

// Store is the durable boundary needed by the B2 sync and apply loops.
type Store interface {
	Close() error

	Stream(context.Context, string) (StreamDocument, error)
	SaveStream(context.Context, StreamDocument) error
	ClearStreamForHigherEpoch(context.Context, string, uint64) error

	Object(context.Context, string, string) (protocol.ObjectStatus, error)
	SaveObject(context.Context, protocol.ObjectStatus, int64) error
	Objects(context.Context) ([]protocol.ObjectStatus, error)
	DeleteObject(context.Context, string, string) error

	EnsureClient(context.Context, ClientIdentity, int64) error
	Client(context.Context, protocol.ClientKey) (ClientRuntime, error)
	Clients(context.Context) ([]ClientRuntime, error)
	// DeleteClient atomically removes the runtime identity and its roster
	// convergence row after the core confirms deletion.
	DeleteClient(context.Context, protocol.ClientKey) error
	UpdateCounters(context.Context, CounterUpdate, int64) error
	// ApplyQuota is content-idempotent per client. Reapplying the same grant
	// after a local scheduled rollover must be a no-op.
	ApplyQuota(context.Context, protocol.ClientKey, QuotaGrant, int64) error
	ApplyScheduledQuota(context.Context, protocol.ClientKey, time.Time) (bool, error)
	// ApplyScheduledQuotas advances every due client in one transaction and
	// returns the number changed. It is the heartbeat path; the keyed form is
	// retained for a future exact-deadline runtime timer.
	ApplyScheduledQuotas(context.Context, time.Time) (int, error)

	EnsureListener(context.Context, protocol.ListenerKey, int64) error
	Listener(context.Context, protocol.ListenerKey) (ListenerRuntime, error)
	Listeners(context.Context) ([]ListenerRuntime, error)
	UpdateListenerCounters(context.Context, ListenerCounterUpdate, int64) error
	ApplyCounterBatch(context.Context, CounterBatch, int64) (CounterBatchResult, error)
	// DeleteListener atomically removes the runtime identity and its config
	// convergence row after the core confirms deletion.
	DeleteListener(context.Context, protocol.ListenerKey) error

	// ClaimCoreCounterEpoch returns a durable monotonically increasing epoch
	// for one supervisor process identity. Repeating the same identity is
	// idempotent; a new process identity advances the epoch before raw Xray
	// counters can be persisted.
	ClaimCoreCounterEpoch(context.Context, string) (uint64, error)
	CoreDeployment(context.Context) (CoreDeployment, error)
	SaveCoreDeployment(context.Context, CoreDeployment) error
	// TouchCoreDeployment advances only applied_at_ms, and only when the saved
	// deployment is identical to the one given; false means it was not, and the
	// caller saves in full.
	TouchCoreDeployment(context.Context, CoreDeployment) (bool, error)

	// EnqueueIssue returns true only when the durable dedupe key was first
	// recorded. Delivered keys remain as tombstones so a persistent condition
	// cannot trigger a tight immediate-report loop after acknowledgement.
	EnqueueIssue(context.Context, string, protocol.Issue, int64) (bool, error)
	PendingOutbox(context.Context, int) (OutboxBatch, error)
	AckOutbox(context.Context, []int64) error

	AcceptTasks(context.Context, []protocol.Task, int64) (TaskAcceptance, error)
	AcceptTasksFenced(context.Context, []protocol.Task, int64, TaskStartClock) (TaskAcceptance, error)
	Task(context.Context, string) (TaskExecution, error)
	RunningTasks(context.Context) ([]TaskExecution, error)
	ClaimNextTask(context.Context, int64) (TaskExecution, error)
	ClaimNextTaskFenced(context.Context, int64, TaskStartClock) (TaskExecution, error)
	ReleaseTaskClaim(context.Context, TaskExecution) error
	CompleteTask(context.Context, string, TaskState, protocol.TaskResult, int64) error

	ObserveReferenceSkew(context.Context, string, string, protocol.Version) (int, error)
	ClearReferenceSkew(context.Context, string, string) error
}

// Package runtime joins the durable desired documents to one production core
// deployment. It intentionally implements agent.Runtime at round scope: the
// legacy per-object state machine may call it many times, but each sync round
// compiles, installs and deploys at most once.
package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/KazuhaHub/passwall-node/v4/corecatalog"
	"github.com/KazuhaHub/passwall-node/v4/internal/agent"
	"github.com/KazuhaHub/passwall-node/v4/internal/agent/auditsink"
	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/install"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/process"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/xray"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

type Installer interface {
	Install(context.Context, install.Request) (install.Installation, error)
}

// AuditRoster receives the snapshot hits are attributed against. The runtime
// pushes it whenever a deployment is confirmed and when the node starts, so what
// the receiver holds is the roster and the rules that are DEPLOYED, which is
// what the running core attributes a hit to, and not whatever was stored last.
type AuditRoster interface {
	// StageRoster is called before a candidate is deployed, with the candidate's
	// snapshot, so that hits from the new core are attributed from its first
	// moment; DiscardStaged when that deployment failed; SetRoster once a
	// deployment is confirmed.
	StageRoster(users map[string]protocol.SubjectKey, ruleIDs []string, egress auditsink.Egress)
	DiscardStaged()
	SetRoster(users map[string]protocol.SubjectKey, ruleIDs []string, egress auditsink.Egress)
}

// AuditGuard is implemented by a receiver that also attributes source guard
// refusals. It is separate from AuditRoster so that a receiver without it keeps
// working; the runtime hands it the plan whenever it hands the roster.
type AuditGuard interface {
	StageGuard(plan auditsink.GuardPlan)
	SetGuard(plan auditsink.GuardPlan)
}

type CompilerFactory func(protocol.CoreSelection) (agentcore.Compiler, error)

type Options struct {
	Store           state.Store
	Installer       Installer
	Supervisor      agentcore.Supervisor
	CompilerFactory CompilerFactory
	Now             func() time.Time
	// Warnf receives operator-facing warnings. Nil discards them.
	Warnf func(format string, args ...any)
	// Audit, when set, is given the deployed roster and rule IDs. Nil means this
	// node records no hits.
	Audit AuditRoster
	// Issues, when set, receives the conditions a compile found that do not stop
	// the deployment (agentcore.Artifact.Issues). Nil discards them.
	Issues agent.IssueSink
}

type Runtime struct {
	store           state.Store
	installer       Installer
	supervisor      agentcore.Supervisor
	compilerFactory CompilerFactory
	now             func() time.Time
	warnf           func(format string, args ...any)
	audit           AuditRoster
	issues          agent.IssueSink
	convergeMu      sync.Mutex
	// The source set file failure now standing, under convergeMu.
	assetFailure  string
	assetFailures int
	assetFailedAt int64
	// beforeStop reads the running core's counters one last time before a
	// deployment replaces it. converge reads it under convergeMu.
	beforeStop        func(context.Context) (bool, error)
	beforeStopTimeout time.Duration
	scheduleWake      chan struct{}
	// idle describes the last successful convergence. converge reads and writes
	// it under convergeMu.
	idle idleRecord
	// policyStatus is what the node reports about the destination policy. It is
	// read by the report builder while converge runs, so it has its own lock.
	policyMu     sync.RWMutex
	policyStatus protocol.PolicyStatus
	// selectedEngine is the engine the desired config asks for, and rejected the
	// objects the last compile left out (agentcore.Artifact.Rejected). Both are
	// read by report building and object convergence while converge writes them.
	stateMu        sync.RWMutex
	selectedEngine string
	rejected       []*agentcore.ObjectError
}

// Engine is the engine the node is to run: the one the desired config selects,
// as of the last convergence attempt, or "" before the first. A capability that
// only one engine has is declared from it, so a switch of engine is reflected on
// the next report.
func (r *Runtime) Engine() string {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	return r.selectedEngine
}

func (r *Runtime) setSelectedEngine(engine string) {
	r.stateMu.Lock()
	r.selectedEngine = engine
	r.stateMu.Unlock()
}

func (r *Runtime) setRejected(rejected []*agentcore.ObjectError) {
	r.stateMu.Lock()
	r.rejected = rejected
	r.stateMu.Unlock()
}

// Rejections are the objects the deployment the core is running left out, one
// entry per object. The processor reconciles every object's reported state
// against them after each round, so an object that was unchanged, and therefore
// not asked about, is still reported as what it is.
func (r *Runtime) Rejections() []agent.ObjectRejection {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	var out []agent.ObjectRejection
	for _, rejected := range r.rejected {
		code := strings.TrimSpace(rejected.Code)
		if code == "" {
			code = "core_config_rejected"
		}
		for _, key := range append([]string{rejected.Key}, rejected.Related...) {
			out = append(out, agent.ObjectRejection{Stream: rejected.Stream, Key: key, Code: code, Err: rejected})
		}
	}
	return out
}

// rejection is the compile's rejection of the object, or nil.
func (r *Runtime) rejection(stream, key string) *agentcore.ObjectError {
	r.stateMu.RLock()
	defer r.stateMu.RUnlock()
	for _, rejected := range r.rejected {
		if rejected.Names(stream, key) {
			return rejected
		}
	}
	return nil
}

// idleRecord is the identity of the last successful convergence: everything a
// compile depends on, and what the core was left running.
type idleRecord struct {
	valid       bool
	fingerprint [sha256.Size]byte
	engine      string
	version     string
	digest      string
	policy      string
	// rejected is what the compile left out of this deployment. It goes with the
	// record: it is published only when the deployment it belongs to is confirmed.
	rejected []*agentcore.ObjectError
}

func New(options Options) (*Runtime, error) {
	if options.Store == nil || options.Installer == nil || options.Supervisor == nil {
		return nil, errors.New("state store, core installer and supervisor are required")
	}
	if options.CompilerFactory == nil {
		options.CompilerFactory = defaultCompilerFactory
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Runtime{
		store: options.Store, installer: options.Installer, supervisor: options.Supervisor,
		compilerFactory: options.CompilerFactory, now: options.Now, warnf: options.Warnf, audit: options.Audit, issues: options.Issues, scheduleWake: make(chan struct{}, 1),
		policyStatus:      protocol.PolicyStatus{State: protocol.PolicyStateApplied},
		beforeStopTimeout: defaultBeforeStopTimeout,
	}, nil
}

// defaultBeforeStopTimeout bounds the last sample of a core that is about to
// be replaced. The deployment is what the round is for; the sample only saves
// what the old core counted since the last report.
const defaultBeforeStopTimeout = 3 * time.Second

// SetBeforeStop registers the last sample of a running core, taken when a
// deployment is about to replace it. A core's counters live in its process:
// whatever it counted since the last observation is gone once it stops. The
// function reports whether the sample changed a quota gate.
//
// It is set after construction because what takes the sample is built from
// the runtime's own collaborators.
func (r *Runtime) SetBeforeStop(sample func(context.Context) (gateChanged bool, err error)) {
	r.convergeMu.Lock()
	r.beforeStop = sample
	r.convergeMu.Unlock()
}

// sampleBeforeStop takes that sample and reports whether it changed a quota
// gate. It cannot fail the round and cannot hold it for longer than the
// timeout: a sample that does not come is lost, and the deployment goes on.
func (r *Runtime) sampleBeforeStop(ctx context.Context, status agentcore.Status) bool {
	if r.beforeStop == nil || status.State != agentcore.ProcessRunning {
		return false
	}
	sampleCtx, cancel := context.WithTimeout(ctx, r.beforeStopTimeout)
	defer cancel()
	gateChanged, err := r.beforeStop(sampleCtx)
	if err != nil {
		if r.warnf != nil {
			r.warnf("last counter sample before replacing the core: %v", err)
		}
		return false
	}
	return gateChanged
}

// PolicyStatus is what the node did with the destination policy: the digest of
// the one the core is running, or of the one it refused. Before the first
// deployment it is applied with no digest, which says "no policy".
//
// The config ETag cannot say this. A policy the core rejected still advances
// the stream, and the node keeps running the previous configuration.
func (r *Runtime) PolicyStatus() protocol.PolicyStatus {
	r.policyMu.RLock()
	defer r.policyMu.RUnlock()
	status := r.policyStatus
	status.Listeners = append([]protocol.ListenerKey(nil), status.Listeners...)
	if len(status.Listeners) == 0 {
		status.Listeners = nil
	}
	return status
}

func (r *Runtime) setPolicyStatus(status protocol.PolicyStatus) {
	r.policyMu.Lock()
	r.policyStatus = status
	r.policyMu.Unlock()
}

func appliedPolicy(digest string) protocol.PolicyStatus {
	return protocol.PolicyStatus{Digest: digest, State: protocol.PolicyStateApplied}
}

// RestoreStatus recovers PolicyStatus after a restart from the last confirmed
// deployment. Without it an agent restarted with an unchanged config would
// report no policy: nothing is redeployed (the idle short-circuit saw to
// that), so nothing would ever set it. Call it before the first report is built.
func (r *Runtime) RestoreStatus(ctx context.Context) error {
	deployment, err := r.store.CoreDeployment(ctx)
	if errors.Is(err, state.ErrNotFound) {
		r.setPolicyStatus(appliedPolicy(""))
		r.publishAudit(nil, nil)
		return nil
	}
	if err != nil {
		return fmt.Errorf("read last confirmed core deployment: %w", err)
	}
	// The engine the node runs, so the first report after a restart still
	// declares what only that engine has (transit.sni.v1 for Xray) before the
	// first convergence has looked at the desired config again.
	r.setSelectedEngine(deployment.Engine)
	var config protocol.ConfigBody
	if err := json.Unmarshal(deployment.ConfigBody, &config); err != nil {
		// Never a reason to refuse to start: the node would then stop
		// reporting and stop receiving rosters. It reports no policy, and the
		// panel resends one.
		if r.warnf != nil {
			r.warnf("the last confirmed config could not be decoded; reporting no destination policy until the next deployment: %v", err)
		}
		r.setPolicyStatus(appliedPolicy(""))
		r.publishAudit(nil, nil)
		return nil
	}
	r.setPolicyStatus(appliedPolicy(protocol.PolicyDigest(config.Policy)))
	// An undecodable roster restores no one: a hit is then unmatched instead of
	// being attributed to someone it may not belong to.
	var roster protocol.RosterBody
	if err := json.Unmarshal(deployment.RosterBody, &roster); err != nil {
		r.publishAudit(&config, nil)
		return nil
	}
	r.publishAudit(&config, &roster)
	return nil
}

// publishAudit hands the audit receiver the emails of the deployed roster, as
// the core knows them (the credential username), and the IDs of the deployed
// policy's rules. Both nil means nothing is deployed.
func (r *Runtime) publishAudit(config *protocol.ConfigBody, roster *protocol.RosterBody) {
	if r.audit == nil {
		return
	}
	users, ruleIDs, egress := auditSnapshot(config, roster)
	r.audit.SetRoster(users, ruleIDs, egress)
	if guard, ok := r.audit.(AuditGuard); ok {
		guard.SetGuard(r.guardPlan(config, roster))
	}
}

// guardPlan is the source guard of a deployment as the receiver reads it: the
// compile's own planning, run over the stored config and roster, so the rule
// tags a webhook event carries resolve to the sets the compile wrote them for.
//
// The compile plans over a snapshot in which a client a local gate closed is
// disabled and at its own clock, which the receiver cannot reproduce. It plans
// over the raw roster with no clock instead, so no client is expired out: the
// plan holds at least every rule the compile emitted, and since a deny tag names
// its set combination (core.GuardDenyTag) an extra rule cannot change what the
// others mean.
func (r *Runtime) guardPlan(config *protocol.ConfigBody, roster *protocol.RosterBody) auditsink.GuardPlan {
	if config == nil || roster == nil {
		return nil
	}
	// A client whose guard does not validate is skipped, not allowed to empty the
	// plan: the compile refuses that client alone, and every other rule it emitted
	// must still resolve.
	clients := make([]protocol.Client, 0, len(roster.Clients))
	for _, client := range roster.Clients {
		if client.SourceGuard != nil && protocol.ValidateClientSourceGuard(client.SourceGuard) != nil {
			continue
		}
		clients = append(clients, client)
	}
	snapshot := agentcore.Snapshot{Listeners: config.Listeners, Clients: clients, Transit: config.Transit}
	plan, err := agentcore.PlanSourceGuard(snapshot, agentcore.ServedListenerKeys(config.Listeners))
	if err != nil {
		return nil
	}
	out := auditsink.GuardPlan{}
	for _, rule := range plan.Rules {
		planned := auditsink.GuardRule{Allow: rule.Allow}
		for _, key := range rule.Sets {
			planned.Sets = append(planned.Sets, auditsink.GuardSet{Key: key, Prefixes: plan.Sets[key]})
		}
		out[rule.Tag], out[rule.OutboundTag()] = planned, planned
	}
	return out
}

// stageAudit hands the receiver the snapshot of a deployment about to start.
func (r *Runtime) stageAudit(config *protocol.ConfigBody, roster *protocol.RosterBody) {
	if r.audit == nil {
		return
	}
	users, ruleIDs, egress := auditSnapshot(config, roster)
	r.audit.StageRoster(users, ruleIDs, egress)
	if guard, ok := r.audit.(AuditGuard); ok {
		guard.StageGuard(r.guardPlan(config, roster))
	}
}

// auditSnapshot also carries the egress the deployment compiles: whether hits
// are to name it, and the links an outbound-tag suffix may name.
func auditSnapshot(config *protocol.ConfigBody, roster *protocol.RosterBody) (map[string]protocol.SubjectKey, []string, auditsink.Egress) {
	users := map[string]protocol.SubjectKey{}
	if roster != nil {
		for _, client := range roster.Clients {
			users[client.Credentials.Username] = client.Subject
		}
	}
	var ruleIDs []string
	if config != nil && config.Policy != nil {
		for _, rule := range config.Policy.Rules {
			ruleIDs = append(ruleIDs, rule.ID)
		}
	}
	var egress auditsink.Egress
	if config != nil {
		egress.Enabled = config.Policy != nil && config.Policy.AuditEgress
		if config.Transit != nil {
			for _, link := range config.Transit.LinksOut {
				egress.Links = append(egress.Links, link.Key)
			}
		}
	}
	return users, ruleIDs, egress
}

func defaultCompilerFactory(selection protocol.CoreSelection) (agentcore.Compiler, error) {
	if selection.Engine != "xray" {
		return nil, fmt.Errorf("core engine %q is unsupported", selection.Engine)
	}
	return xray.Compiler{
		CoreVersion: selection.Version, AllowRestrictedReality: selection.AllowRestrictedReality,
	}, nil
}

// NewRound returns a fresh memoization scope. The first object operation (or
// Finalize for an empty document) performs the whole deployment; later calls
// reuse that exact result and can never trigger a second transition.
func (r *Runtime) NewRound() agent.RuntimeRound { return &round{owner: r} }

func (r *Runtime) UpsertListener(ctx context.Context, listener protocol.Listener) error {
	return r.runSingle(ctx, func(scoped agent.RuntimeRound) error { return scoped.UpsertListener(ctx, listener) })
}

func (r *Runtime) RemoveListener(ctx context.Context, key protocol.ListenerKey) error {
	return r.runSingle(ctx, func(scoped agent.RuntimeRound) error { return scoped.RemoveListener(ctx, key) })
}

func (r *Runtime) UpsertTransit(ctx context.Context, key string) error {
	return r.runSingle(ctx, func(scoped agent.RuntimeRound) error {
		transit, ok := scoped.(agent.TransitRuntime)
		if !ok {
			return errors.New("runtime round cannot relay transit")
		}
		return transit.UpsertTransit(ctx, key)
	})
}

func (r *Runtime) UpsertClient(ctx context.Context, client protocol.Client) error {
	return r.runSingle(ctx, func(scoped agent.RuntimeRound) error { return scoped.UpsertClient(ctx, client) })
}

func (r *Runtime) RemoveClient(ctx context.Context, key protocol.ClientKey) error {
	return r.runSingle(ctx, func(scoped agent.RuntimeRound) error { return scoped.RemoveClient(ctx, key) })
}

func (r *Runtime) runSingle(ctx context.Context, operation func(agent.RuntimeRound) error) error {
	scoped := r.NewRound()
	if err := operation(scoped); err != nil {
		return err
	}
	return scoped.Finalize(ctx)
}

// Converge applies the latest durable desired state without requiring a PSP
// response. Synchronizer uses it after a failed round so locally advanced
// quota gates still deny access during a control-plane outage.
func (r *Runtime) Converge(ctx context.Context) error {
	r.convergeMu.Lock()
	defer r.convergeMu.Unlock()
	// Runs before the unlock, on every way out.
	defer r.ensureAssets(ctx)
	return r.converge(ctx)
}

// RunExpiryLoop removes enabled clients at their already-delivered absolute
// deadline even when PSP is unreachable. It owns no policy and invents no TTL:
// every timer comes directly from the durable roster document.
func (r *Runtime) RunExpiryLoop(ctx context.Context, onError func(error)) error {
	if onError == nil {
		onError = func(error) {}
	}
	retry := time.Duration(0)
	for {
		deadline, exists, err := r.nextExpiry(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			onError(fmt.Errorf("schedule local client expiry: %w", err))
			retry = nextExpiryRetry(retry)
		}

		var timer *time.Timer
		var timerC <-chan time.Time
		switch {
		case retry > 0:
			timer = time.NewTimer(retry)
			timerC = timer.C
		case exists:
			delay := deadline.Sub(r.now())
			if delay < 0 {
				delay = 0
			}
			timer = time.NewTimer(delay)
			timerC = timer.C
		}

		select {
		case <-ctx.Done():
			stopTimer(timer)
			return nil
		case <-r.scheduleWake:
			stopTimer(timer)
			retry = 0
			continue
		case <-timerC:
		}
		if err := r.Converge(ctx); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			onError(fmt.Errorf("enforce local client expiry: %w", err))
			retry = nextExpiryRetry(retry)
			continue
		}
		retry = 0
	}
}

func (r *Runtime) nextExpiry(ctx context.Context) (time.Time, bool, error) {
	document, err := r.store.Stream(ctx, protocol.StreamRoster)
	if errors.Is(err, state.ErrNotFound) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	var roster protocol.RosterBody
	if err := json.Unmarshal(document.Body, &roster); err != nil {
		return time.Time{}, false, fmt.Errorf("decode desired roster: %w", err)
	}
	processedThrough := int64(0)
	deployment, err := r.store.CoreDeployment(ctx)
	if err == nil && bytes.Equal(document.Body, deployment.RosterBody) {
		processedThrough = deployment.AppliedAtMS
	} else if err != nil && !errors.Is(err, state.ErrNotFound) {
		return time.Time{}, false, err
	}
	var earliest int64
	for _, client := range roster.Clients {
		if !client.Enabled || client.ExpiresAtMS <= processedThrough {
			continue
		}
		if earliest == 0 || client.ExpiresAtMS < earliest {
			earliest = client.ExpiresAtMS
		}
	}
	if earliest == 0 {
		return time.Time{}, false, nil
	}
	return time.UnixMilli(earliest), true, nil
}

func nextExpiryRetry(previous time.Duration) time.Duration {
	if previous < time.Second {
		return time.Second
	}
	previous *= 2
	if previous > 30*time.Second {
		return 30 * time.Second
	}
	return previous
}

func stopTimer(timer *time.Timer) {
	if timer == nil || timer.Stop() {
		return
	}
	select {
	case <-timer.C:
	default:
	}
}

func (r *Runtime) wakeExpirySchedule() {
	select {
	case r.scheduleWake <- struct{}{}:
	default:
	}
}

type round struct {
	owner *Runtime
	once  sync.Once
	err   error
}

func (r *round) UpsertListener(ctx context.Context, listener protocol.Listener) error {
	return r.objectResult(ctx, protocol.StreamConfig, string(listener.Key))
}

func (r *round) RemoveListener(ctx context.Context, key protocol.ListenerKey) error {
	return r.objectResult(ctx, protocol.StreamConfig, string(key))
}

// UpsertTransit reports one transit object's outcome from the round's single
// convergence, exactly as a listener's.
func (r *round) UpsertTransit(ctx context.Context, key string) error {
	return r.objectResult(ctx, protocol.StreamConfig, key)
}

func (r *round) UpsertClient(ctx context.Context, client protocol.Client) error {
	return r.objectResult(ctx, protocol.StreamRoster, string(client.Key))
}

func (r *round) RemoveClient(ctx context.Context, key protocol.ClientKey) error {
	return r.objectResult(ctx, protocol.StreamRoster, string(key))
}

func (r *round) Finalize(ctx context.Context) error { return r.ensure(ctx) }

func (r *round) ensure(ctx context.Context) error {
	r.once.Do(func() { r.err = r.owner.Converge(ctx) })
	return r.err
}

func (r *round) objectResult(ctx context.Context, stream, key string) error {
	err := r.ensure(ctx)
	if err == nil {
		// The deployment went ahead without this object: it is rejected, and
		// nothing else is.
		if rejected := r.owner.rejection(stream, key); rejected != nil {
			code := strings.TrimSpace(rejected.Code)
			if code == "" {
				code = "core_config_rejected"
			}
			return &agent.RejectedError{Code: code, Err: rejected}
		}
		return nil
	}
	var compileErr *agentcore.ObjectError
	if errors.As(err, &compileErr) && compileErr.Names(stream, key) {
		code := strings.TrimSpace(compileErr.Code)
		if code == "" {
			code = "core_config_rejected"
		}
		return &agent.RejectedError{Code: code, Err: err}
	}
	return err
}

func (r *Runtime) converge(ctx context.Context) error {
	config, configETag, err := loadBody[protocol.ConfigBody](ctx, r.store, protocol.StreamConfig)
	if err != nil {
		return fmt.Errorf("load desired config: %w", err)
	}
	roster, rosterETag, err := optionalBody[protocol.RosterBody](ctx, r.store, protocol.StreamRoster)
	if err != nil {
		return fmt.Errorf("load desired roster: %w", err)
	}
	selection, err := resolveSelection(config.Core)
	if err != nil {
		return err
	}
	r.setSelectedEngine(selection.Engine)
	compiler, err := r.compilerFactory(selection)
	if err != nil {
		return fmt.Errorf("construct %s compiler: %w", selection.Engine, err)
	}
	var (
		snapshot     agentcore.Snapshot
		policyDigest string
		artifact     agentcore.Artifact
		record       idleRecord
		installed    install.Installation
	)
	// The plan is made twice at most. Once a deployment is known to be needed
	// and its core is installed, the core it replaces is sampled one last time; if that sample closes a
	// quota gate, the plan is made again so that the closure is part of this
	// deployment and not the reason for another restart right after it.
	for sampled := false; ; {
		snapshot = agentcore.Snapshot{
			Listeners:         append([]protocol.Listener(nil), config.Listeners...),
			Now:               r.now(),
			DestinationPolicy: config.Policy,
			Transit:           config.Transit,
		}
		if roster != nil {
			snapshot.Clients = append([]protocol.Client(nil), roster.Clients...)
			localClients, err := r.store.Clients(ctx)
			if err != nil {
				return fmt.Errorf("load local client gates: %w", err)
			}
			localByKey := make(map[protocol.ClientKey]state.ClientRuntime, len(localClients))
			for _, local := range localClients {
				localByKey[local.Key] = local
			}
			for index := range snapshot.Clients {
				local, exists := localByKey[snapshot.Clients[index].Key]
				if !exists {
					continue
				}
				// A closed gate is an explicit local deny. A grant whose baseline
				// is above the counter reads as unconfigured: the counter is not
				// the one PSP measured (the row was created anew). Fail closed
				// until PSP re-anchors that grant. A truly unlimited client has
				// no headroom and remains enabled.
				if local.Gate == protocol.GateClosed ||
					(local.Gate == protocol.GateUnconfigured && local.HeadroomBytes != nil) {
					snapshot.Clients[index].Enabled = false
				}
			}
		}
		policyDigest = protocol.PolicyDigest(config.Policy)
		fingerprint := convergeFingerprint(configETag, rosterETag, selection, snapshot)
		status := r.supervisor.Status()
		// A policy can be megabytes, and a round in which nothing changed must not
		// compile it and rewrite it into the database every poll. The core is
		// already running the artifact these inputs produced, so there is nothing
		// to do.
		if r.idle.valid && r.idle.fingerprint == fingerprint && status.State == agentcore.ProcessRunning &&
			status.Engine == r.idle.engine && status.Version == r.idle.version && status.ConfigDigest == r.idle.digest {
			r.setPolicyStatus(appliedPolicy(r.idle.policy))
			r.setRejected(r.idle.rejected)
			return nil
		}
		artifact, err = compiler.Compile(ctx, snapshot)
		if err != nil {
			var policyErr *agentcore.PolicyError
			if errors.As(err, &policyErr) {
				listeners := append([]protocol.ListenerKey(nil), policyErr.Listeners...)
				sort.Slice(listeners, func(i, j int) bool { return listeners[i] < listeners[j] })
				// A status that names more listeners than the wire allows would fail
				// validation and be dropped, hiding the rejection altogether.
				if len(listeners) > protocol.MaxPolicyStatusListeners {
					listeners = listeners[:protocol.MaxPolicyStatusListeners]
				}
				r.setPolicyStatus(protocol.PolicyStatus{
					Digest: policyDigest, State: protocol.PolicyStateRejected, IssueCode: policyErr.Code, Listeners: listeners,
				})
			}
			return err
		}
		if err := validateArtifact(artifact); err != nil {
			return fmt.Errorf("compiler returned invalid artifact: %w", err)
		}
		r.recordArtifactIssues(ctx, artifact)
		// Read again: a core that died while the policy was compiling is not
		// running what it was running when this round began.
		status = r.supervisor.Status()
		record = idleRecord{
			valid: true, fingerprint: fingerprint, engine: selection.Engine, version: selection.Version,
			digest: artifact.Digest, policy: policyDigest, rejected: artifact.Rejected,
		}
		if status.State == agentcore.ProcessRunning && status.Engine == selection.Engine &&
			status.Version == selection.Version && status.ConfigDigest == artifact.Digest {
			return r.saveDeployment(ctx, selection, artifact, config, roster, record)
		}
		// Installed before the sample: fetching a core can take a while, and
		// everything the old core carries meanwhile would be past the sample.
		installed, err = r.installer.Install(ctx, install.Request{
			Engine: selection.Engine, Version: selection.Version,
			AcceptRestricted: selection.AllowRestrictedReality, CurrentConfiguration: artifact.Config,
			Assets: artifact.Assets,
		})
		if err != nil {
			return fmt.Errorf("install %s %s: %w", selection.Engine, selection.Version, err)
		}
		if installed.Engine != selection.Engine || installed.Version != selection.Version || installed.BinaryPath == "" {
			return errors.New("core installer returned a mismatched installation")
		}
		if sampled || !r.sampleBeforeStop(ctx, status) {
			break
		}
		sampled = true
	}
	deployment := agentcore.Deployment{
		Artifact: artifact, Engine: installed.Engine,
		BinaryPath: installed.BinaryPath, Version: installed.Version,
	}
	// Before the core starts, not after: it sends hits as soon as it is up.
	r.stageAudit(config, roster)
	if err := r.supervisor.Deploy(ctx, deployment); err != nil {
		if r.audit != nil {
			r.audit.DiscardStaged()
		}
		if config.Policy != nil && errors.Is(err, process.ErrCandidateRejected) &&
			r.policyCausedRejection(ctx, compiler, snapshot, deployment) {
			r.setPolicyStatus(protocol.PolicyStatus{
				Digest: policyDigest, State: protocol.PolicyStateRejected, IssueCode: protocol.IssueDestinationPolicyRejected,
			})
		}
		return fmt.Errorf("deploy %s %s: %w", selection.Engine, selection.Version, err)
	}
	if err := r.saveDeployment(ctx, selection, artifact, config, roster, record); err != nil {
		// The core is running the staged snapshot, so the union stays correct
		// until the next converge; clear it anyway so the sink never keeps a
		// stage that no confirmed deployment owns.
		if r.audit != nil {
			r.audit.DiscardStaged()
		}
		return err
	}
	return nil
}

// ensureAssets looks after the files of the configuration the core is to run,
// however the round went: a refused new configuration leaves the old one in
// force. A failure never fails the round; it is reported, once for as long as
// it stays the same, and tried again at the next one. Callers hold convergeMu.
func (r *Runtime) ensureAssets(ctx context.Context) {
	err := r.supervisor.EnsureAssets(ctx)
	if err == nil {
		r.assetFailure = ""
		return
	}
	if r.warnf != nil {
		r.warnf("%v", err)
	}
	if r.issues == nil {
		return
	}
	// Which files are failing; the text after them differs from try to try.
	var failing []string
	for _, line := range strings.Split(err.Error(), "\n") {
		what, _, _ := strings.Cut(line, ":")
		failing = append(failing, what)
	}
	if signature := strings.Join(failing, ","); r.assetFailure != signature {
		r.assetFailure = signature
		r.assetFailures++
		r.assetFailedAt = r.now().UnixMilli()
	}
	code := agent.LocalIssueSourceSetFileFailed
	if _, recordErr := r.issues.Record(ctx, agent.LocalIssue{
		Kind: code, Stream: protocol.StreamConfig,
		// The panel tells issues apart by their detail; the log above keeps the
		// temporary file's name.
		Detail:    assetTempName.ReplaceAllString(err.Error(), ".asset-tmp"),
		DedupeKey: fmt.Sprintf("%s:%d:%d", code, r.assetFailedAt, r.assetFailures),
	}); recordErr != nil && r.warnf != nil {
		r.warnf("record %s: %v", code, recordErr)
	}
}

// assetTempName matches the temporary file agentcore.WriteAssets renames from.
var assetTempName = regexp.MustCompile(`\.asset-[0-9]+`)

// policyCausedRejection answers whether the core's refusal of a candidate was
// the policy's doing: the same snapshot without the policy compiles and passes
// the core's own check. It only checks; nothing is deployed. A snapshot that
// fails without the policy too was refused for some other reason, most likely a
// listener the core dislikes, and blaming the policy for that would send the
// panel into a fallback that cannot help.
func (r *Runtime) policyCausedRejection(ctx context.Context, compiler agentcore.Compiler, snapshot agentcore.Snapshot, deployment agentcore.Deployment) bool {
	snapshot.DestinationPolicy = nil
	artifact, err := compiler.Compile(ctx, snapshot)
	if err != nil || validateArtifact(artifact) != nil {
		return false
	}
	deployment.Artifact = artifact
	return r.supervisor.Validate(ctx, deployment) == nil
}

// convergeFingerprint hashes every input a compile depends on. The roster and
// the config are identified by their ETags; the rest is what changes without a
// new document: a client's local gate, and a client's expiry, which the
// compilers apply against the snapshot's clock. Each client contributes its
// enabled bit after the local gate AND its expired bit, separately: a deadline
// passing must end the short-circuit even for a client the gate had already
// disabled, because the round that follows is what advances applied_at_ms, and
// the expiry loop re-arms on a deadline that applied_at_ms has not passed.
func convergeFingerprint(configETag, rosterETag protocol.ETag, selection protocol.CoreSelection, snapshot agentcore.Snapshot) [sha256.Size]byte {
	hash := sha256.New()
	field := func(value string) {
		fmt.Fprintf(hash, "%d:%s;", len(value), value)
	}
	field(string(configETag))
	field(string(rosterETag))
	field(selection.Engine)
	field(selection.Version)
	field(fmt.Sprint(selection.AllowRestrictedReality))
	nowMS := snapshot.Now.UnixMilli()
	for _, client := range snapshot.Clients {
		expired := client.ExpiresAtMS > 0 && !snapshot.Now.IsZero() && nowMS >= client.ExpiresAtMS
		field(string(client.Key))
		field(fmt.Sprint(client.Enabled))
		field(fmt.Sprint(expired))
	}
	var sum [sha256.Size]byte
	copy(sum[:], hash.Sum(nil))
	return sum
}

func (r *Runtime) saveDeployment(
	ctx context.Context,
	selection protocol.CoreSelection,
	artifact agentcore.Artifact,
	config *protocol.ConfigBody,
	roster *protocol.RosterBody,
	record idleRecord,
) error {
	configBody, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("encode applied config body: %w", err)
	}
	if roster == nil {
		roster = &protocol.RosterBody{Clients: []protocol.Client{}}
	}
	rosterBody, err := json.Marshal(roster)
	if err != nil {
		return fmt.Errorf("encode applied roster body: %w", err)
	}
	appliedAtMS := r.now().UnixMilli()
	if appliedAtMS <= 0 {
		return errors.New("runtime clock must be after Unix epoch")
	}
	deployment := state.CoreDeployment{
		Engine: selection.Engine, Version: selection.Version, ConfigDigest: artifact.Digest,
		Artifact: append([]byte(nil), artifact.Config...), ConfigBody: configBody, RosterBody: rosterBody,
		AppliedAtMS: appliedAtMS,
	}
	// When the digest and both bodies are what is already saved, only
	// applied_at_ms has to move: the expiry schedule reads it to know how far
	// expiry has been processed, and the artifact and bodies can be megabytes.
	touched, err := r.store.TouchCoreDeployment(ctx, deployment)
	if err != nil {
		return fmt.Errorf("record confirmed core deployment: %w", err)
	}
	if !touched {
		if err := r.store.SaveCoreDeployment(ctx, deployment); err != nil {
			return fmt.Errorf("record confirmed core deployment: %w", err)
		}
	}
	r.idle = record
	r.setRejected(record.rejected)
	r.setPolicyStatus(appliedPolicy(record.policy))
	r.publishAudit(config, roster)
	r.wakeExpirySchedule()
	return nil
}

func resolveSelection(selection protocol.CoreSelection) (protocol.CoreSelection, error) {
	if selection.Engine == "" && selection.Version == "" && !selection.AllowRestrictedReality {
		recommended, err := corecatalog.Recommended("xray")
		if err != nil {
			return protocol.CoreSelection{}, err
		}
		return protocol.CoreSelection{Engine: recommended.Engine, Version: recommended.Version}, nil
	}
	if strings.TrimSpace(selection.Engine) != selection.Engine || strings.TrimSpace(selection.Version) != selection.Version {
		return protocol.CoreSelection{}, errors.New("core engine and version must be canonical")
	}
	release, err := corecatalog.Resolve(selection.Engine, selection.Version)
	if err != nil {
		return protocol.CoreSelection{}, fmt.Errorf("resolve desired core: %w", err)
	}
	if release.RequiresConfirmation != selection.AllowRestrictedReality {
		return protocol.CoreSelection{}, errors.New("restricted core acknowledgement does not match the catalog")
	}
	selection.Engine = release.Engine
	selection.Version = release.Version
	return selection, nil
}

func loadBody[T any](ctx context.Context, store state.Store, stream string) (*T, protocol.ETag, error) {
	document, err := store.Stream(ctx, stream)
	if err != nil {
		return nil, "", err
	}
	var body T
	if err := json.Unmarshal(document.Body, &body); err != nil {
		return nil, "", fmt.Errorf("decode %s body: %w", stream, err)
	}
	return &body, document.ETag, nil
}

func optionalBody[T any](ctx context.Context, store state.Store, stream string) (*T, protocol.ETag, error) {
	body, etag, err := loadBody[T](ctx, store, stream)
	if errors.Is(err, state.ErrNotFound) {
		return nil, "", nil
	}
	return body, etag, err
}

func validateArtifact(artifact agentcore.Artifact) error {
	if len(artifact.Config) == 0 {
		return errors.New("configuration is empty")
	}
	digest := sha256.Sum256(artifact.Config)
	want := hex.EncodeToString(digest[:])
	if artifact.Digest != want {
		return fmt.Errorf("digest %q does not match %q", artifact.Digest, want)
	}
	return nil
}

var (
	_ agent.TransitRuntime     = (*Runtime)(nil)
	_ agent.TransitRuntime     = (*round)(nil)
	_ agent.Runtime            = (*Runtime)(nil)
	_ agent.RoundScopedRuntime = (*Runtime)(nil)
	_ agent.RuntimeRound       = (*round)(nil)
)

// recordArtifactIssues reports what the compile found and did not refuse. An
// issue that cannot be stored is warned about and never fails the deployment:
// it describes a rule the compile left out, not a reason to leave the node
// unconfigured.
func (r *Runtime) recordArtifactIssues(ctx context.Context, artifact agentcore.Artifact) {
	for _, issue := range artifact.Issues {
		if r.issues == nil {
			if r.warnf != nil {
				r.warnf("%s: %s: %s", issue.Code, issue.Key, issue.Detail)
			}
			continue
		}
		_, err := r.issues.Record(ctx, agent.LocalIssue{
			Kind: agent.LocalIssueKind(issue.Code), Stream: protocol.StreamConfig, Key: issue.Key,
			DedupeKey: fmt.Sprintf("%s:%s:%s", issue.Code, issue.Key, artifact.Digest), Detail: issue.Detail,
		})
		if err != nil && r.warnf != nil {
			r.warnf("record %s for %s: %v", issue.Code, issue.Key, err)
		}
	}
}

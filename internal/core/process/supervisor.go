// Package process implements the cross-platform lifecycle half of a proxy
// core adapter. It knows processes and durable config artifacts, not Xray JSON.
package process

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/nodeevent"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

const (
	currentConfigName  = "current.json"
	previousConfigName = "previous.json"
	maxCommandOutput   = 64 << 10
	// assetDirectoryName holds, under the state directory, the files that the
	// current and previous configurations name (see agentcore.Asset).
	// assetCheckPattern is where a candidate's files stand while it is checked,
	// so that checking one changes nothing.
	assetDirectoryName = "assets"
	assetCheckPattern  = ".assets-check-*"
)

// ErrCandidateRejected means the core's own configuration check ran to
// completion and exited non-zero: the core read the candidate and said no.
//
// IT IS EVIDENCE ABOUT THE CONFIGURATION AND NOTHING ELSE. A check that timed
// out, a binary that could not be executed and a core that started and then
// died are different failures that say nothing about what the candidate
// contained, so none of them carries it. Blaming a destination policy for one
// of those would turn an unrelated fault into a policy rejection.
var ErrCandidateRejected = errors.New("core rejected the candidate configuration")

type Options struct {
	Binary       string
	Engine       string
	Version      string
	StateDir     string
	Commands     CommandResolver
	Stdout       io.Writer
	Stderr       io.Writer
	CheckTimeout time.Duration
	StartGrace   time.Duration
	StopTimeout  time.Duration
	// CopyDirectories lists the directories of installed cores that may hold a
	// copy of source set files (see handleApply); copies no configuration of
	// theirs needs are removed from them after a switch. Nil means only the
	// running core's own directory is ever cleaned.
	CopyDirectories func() []string
	// Events records core lifecycle transitions for a later diagnostic. NIL
	// RECORDS NOTHING, which is what a build without one should do.
	Events nodeevent.Recorder
	// OnUnexpectedExit preserves the process exit detail in the local journal.
	// LastError alone is transient and is cleared as soon as recovery succeeds.
	OnUnexpectedExit func(error)
	RetryMin         time.Duration
	RetryMax         time.Duration
	// StableAfter is how long a child must stay up before the restart backoff is
	// forgotten. A start that merely survives StartGrace proves nothing: a core
	// that dies seconds later (killed for memory, crashing on its first
	// connection) would otherwise be restarted after RetryMin forever. Zero means
	// the 30 second default.
	StableAfter time.Duration
	// NewTimer and Rand exist so tests can drive the restart wait without
	// sleeping; nil means time.NewTimer and math/rand/v2. Rand(n) returns a
	// value in [0, n).
	NewTimer func(time.Duration) *time.Timer
	Rand     func(n int64) int64
	// RequireInitialConfigDigest makes restart fail closed: current.json is
	// started only when its digest equals the last deployment durably confirmed
	// by the runtime. A stale/tampered or crash-orphaned file is retained for
	// diagnosis but cannot become an unreported active configuration.
	RequireInitialConfigDigest bool
	InitialConfigDigest        string
	Now                        func() time.Time
}

// AssetDirectory is where a supervisor with this state directory keeps the
// files its stored configurations name.
func AssetDirectory(stateDir string) string { return filepath.Join(stateDir, assetDirectoryName) }

// Command describes one engine's stable CLI contract. Keeping it behind a
// resolver makes an engine switch change the binary and its invocation as one
// deployment identity; process.Supervisor itself remains core-neutral.
type Command struct {
	RunArgs      func(configPath string) []string
	ValidateArgs func(configPath string) []string
}

type CommandResolver func(engine string) (Command, error)

type applyRequest struct {
	ctx        context.Context
	deployment agentcore.Deployment
	candidate  string
	done       chan error
}

type managedProcess struct {
	command *exec.Cmd
	done    chan error
}

// Supervisor owns exactly one child process. All process transitions happen on
// the Run goroutine; Apply serializes validation and hands it one candidate.
// This prevents two sync rounds from interleaving stop/switch/start sequences.
type Supervisor struct {
	options Options

	applyMu      sync.Mutex
	keeper       agentcore.AssetKeeper
	mu           sync.RWMutex
	status       agentcore.Status
	started      bool
	launches     uint64
	ready        chan struct{}
	done         chan struct{}
	runErr       error
	apply        chan applyRequest
	activeEngine string
	activeBinary string
	// assets are the files of the current configuration, under mu.
	assets []agentcore.Asset
	// handle names the running core for host telemetry. It is set once a start
	// has survived its grace period and cleared wherever the child is known to
	// be gone.
	//
	// A STALE COPY WOULD STILL BE SAFE — the whole point of carrying StartTicks
	// is that a reused PID is detectable by the reader — but publishing a handle
	// for a core this supervisor already reaped would tell a collector to go
	// looking for something that is not there.
	handle agentcore.ProcessHandle
}

func NewSupervisor(options Options) (*Supervisor, error) {
	if !filepath.IsAbs(options.Binary) {
		return nil, errors.New("core binary path must be absolute")
	}
	if options.StateDir == "" || !filepath.IsAbs(options.StateDir) {
		return nil, errors.New("core state directory must be absolute")
	}
	if strings.TrimSpace(options.Engine) == "" || strings.TrimSpace(options.Engine) != options.Engine {
		return nil, errors.New("initial core engine is required and must be canonical")
	}
	if options.Commands == nil {
		return nil, errors.New("core command resolver is required")
	}
	if _, err := resolveCommand(options.Commands, options.Engine); err != nil {
		return nil, fmt.Errorf("resolve initial core command: %w", err)
	}
	if options.CheckTimeout <= 0 {
		options.CheckTimeout = 15 * time.Second
	}
	if options.StartGrace <= 0 {
		options.StartGrace = 750 * time.Millisecond
	}
	if options.StopTimeout <= 0 {
		options.StopTimeout = 10 * time.Second
	}
	if options.RetryMin <= 0 {
		options.RetryMin = 500 * time.Millisecond
	}
	if options.RetryMax <= 0 {
		options.RetryMax = 30 * time.Second
	}
	if options.RetryMax < options.RetryMin {
		return nil, errors.New("maximum retry delay is below minimum retry delay")
	}
	if options.StableAfter <= 0 {
		options.StableAfter = 30 * time.Second
	}
	if options.NewTimer == nil {
		options.NewTimer = time.NewTimer
	}
	if options.Rand == nil {
		options.Rand = rand.Int64N
	}
	if options.RequireInitialConfigDigest && options.InitialConfigDigest != "" {
		decoded, err := hex.DecodeString(options.InitialConfigDigest)
		if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != options.InitialConfigDigest {
			return nil, errors.New("initial core config digest must be lowercase SHA-256")
		}
	}
	if options.Stdout == nil {
		options.Stdout = os.Stdout
	}
	if options.Stderr == nil {
		options.Stderr = os.Stderr
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	// A check that was killed leaves its directory behind.
	leftovers, _ := filepath.Glob(filepath.Join(options.StateDir, assetCheckPattern))
	for _, leftover := range leftovers {
		_ = os.RemoveAll(leftover)
	}
	return &Supervisor{
		options: options,
		status: agentcore.Status{
			State: agentcore.ProcessStopped, Engine: options.Engine, Version: options.Version, BinaryPath: options.Binary,
			LastChangedAt: options.Now().UTC(),
		},
		ready:        make(chan struct{}),
		done:         make(chan struct{}),
		apply:        make(chan applyRequest),
		activeEngine: options.Engine,
		activeBinary: options.Binary,
	}, nil
}

func (s *Supervisor) Status() agentcore.Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status
}

// ProcessHandle reports the identity of the running core.
//
// The two return values answer different questions and must not be collapsed: a
// false means NO CORE IS RUNNING, which is a business state, while a true with
// an unverifiable handle means a core IS running but this platform cannot prove
// which process it is. A collector renders the first as stopped and the second
// as unavailable — neither as a working core with zero resource usage.
func (s *Supervisor) ProcessHandle() (agentcore.ProcessHandle, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.handle.PID == 0 {
		return agentcore.ProcessHandle{}, false
	}
	return s.handle, true
}

// recordHandle captures the identity of a child that has survived its grace
// period.
//
// A failed start-time read is NOT an error here. The handle is still recorded
// with a zero start time so that ProcessHandle can say "a core is running" while
// Verifiable reports that it cannot be checked; the collector then drops the
// core section instead of reading counters it cannot attribute.
func (s *Supervisor) recordHandle(pid int) {
	startTicks, err := processStartTicks(pid)
	if err != nil {
		startTicks = 0
	}
	s.mu.Lock()
	s.handle = agentcore.ProcessHandle{PID: pid, StartTicks: startTicks}
	s.mu.Unlock()
}

func (s *Supervisor) clearHandle() {
	s.mu.Lock()
	s.handle = agentcore.ProcessHandle{}
	s.mu.Unlock()
}

func (s *Supervisor) Apply(ctx context.Context, artifact agentcore.Artifact) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.RLock()
	deployment := agentcore.Deployment{
		Artifact: artifact, Engine: s.activeEngine, BinaryPath: s.activeBinary, Version: s.status.Version,
	}
	s.mu.RUnlock()
	return s.deployLocked(ctx, deployment)
}

func (s *Supervisor) Deploy(ctx context.Context, deployment agentcore.Deployment) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.deployLocked(ctx, deployment)
}

// Validate runs the core's own check on a candidate and nothing else: the
// running core, the stored configuration and the status are not touched. It
// reports ErrCandidateRejected when the core refused the configuration.
func (s *Supervisor) Validate(ctx context.Context, deployment agentcore.Deployment) error {
	if err := validateDeployment(deployment); err != nil {
		return err
	}
	if err := os.MkdirAll(s.options.StateDir, 0o700); err != nil {
		return fmt.Errorf("create core state directory: %w", err)
	}
	candidate, err := writeCandidate(s.options.StateDir, deployment.Artifact.Config)
	if err != nil {
		return err
	}
	defer os.Remove(candidate)
	return s.validateCandidate(ctx, deployment, candidate)
}

func (s *Supervisor) deployLocked(ctx context.Context, deployment agentcore.Deployment) error {
	if err := validateDeployment(deployment); err != nil {
		return err
	}
	if err := os.MkdirAll(s.options.StateDir, 0o700); err != nil {
		return fmt.Errorf("create core state directory: %w", err)
	}
	candidate, err := writeCandidate(s.options.StateDir, deployment.Artifact.Config)
	if err != nil {
		return err
	}
	defer os.Remove(candidate)
	if err := s.validateCandidate(ctx, deployment, candidate); err != nil {
		return err
	}
	request := applyRequest{ctx: ctx, deployment: deployment, candidate: candidate, done: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.stoppedError()
	case <-s.ready:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.stoppedError()
	case s.apply <- request:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.stoppedError()
	case err := <-request.done:
		return err
	}
}

func (s *Supervisor) Run(ctx context.Context) (runErr error) {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("core supervisor is already running")
	}
	s.started = true
	close(s.ready)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.runErr = runErr
		close(s.done)
		s.mu.Unlock()
	}()

	if err := os.MkdirAll(s.options.StateDir, 0o700); err != nil {
		return fmt.Errorf("create core state directory: %w", err)
	}
	configPath := filepath.Join(s.options.StateDir, currentConfigName)
	config, err := readRegularFile(configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read current core config: %w", err)
	}
	current := artifactFromConfig(config)
	currentEngine := s.options.Engine
	currentBinary := s.options.Binary
	currentVersion := s.options.Version
	if s.options.RequireInitialConfigDigest && current.Digest != s.options.InitialConfigDigest {
		current = agentcore.Artifact{}
		if len(config) != 0 || s.options.InitialConfigDigest != "" {
			s.setDegraded("stored core config does not match the last confirmed deployment")
		}
	} else if len(config) != 0 {
		s.setDigest(current.Digest)
		current.Assets = s.loadAssets(current.Config, currentBinary)
		s.holdAssets(current.Assets)
	}

	var child *managedProcess
	// retryDelay is the nominal wait before the next restart attempt after the
	// core died on its own. It is forgotten (reset to RetryMin) only when a child
	// is seen to have stayed up for StableAfter, never merely because a start
	// succeeded: start returns once the child survives StartGrace, which a core
	// that crashes on its first connection does easily.
	retryDelay := s.options.RetryMin
	// childSince is when the current child was last seen to start; it is only
	// meaningful while child != nil. It is refreshed whenever the child changes
	// identity, including a deployment replacing it.
	var childSince time.Time
	for {
		if child == nil && len(current.Config) != 0 {
			started, startErr := s.start(ctx, ctx, currentEngine, currentBinary, configPath, current)
			if startErr == nil {
				child = started
				childSince = s.options.Now()
				s.setRunning("")
			} else if ctx.Err() == nil {
				s.setDegraded(fmt.Sprintf("start core: %v", startErr))
			}
		}

		if ctx.Err() != nil {
			if child != nil {
				_ = s.stop(child)
			}
			s.setStopped("")
			return nil
		}

		if child == nil {
			var retry <-chan time.Time
			var timer *time.Timer
			if len(current.Config) != 0 {
				timer = s.options.NewTimer(jitterDelay(retryDelay, s.options.Rand))
				retry = timer.C
			}
			select {
			case <-ctx.Done():
				if timer != nil {
					timer.Stop()
				}
				continue
			case request := <-s.apply:
				if timer != nil {
					timer.Stop()
				}
				before := deployed{current.Digest, currentEngine, currentVersion}
				current, currentEngine, currentBinary, currentVersion, child = s.handleApply(ctx, request, current, currentEngine, currentBinary, currentVersion, child, configPath)
				if child != nil {
					childSince = s.options.Now()
					if before != (deployed{current.Digest, currentEngine, currentVersion}) {
						retryDelay = s.options.RetryMin
					}
				}
			case <-retry:
				retryDelay = nextBackoff(retryDelay, s.options.RetryMax)
			}
			continue
		}

		select {
		case <-ctx.Done():
			continue
		case request := <-s.apply:
			previous := child
			before := deployed{current.Digest, currentEngine, currentVersion}
			current, currentEngine, currentBinary, currentVersion, child = s.handleApply(ctx, request, current, currentEngine, currentBinary, currentVersion, child, configPath)
			if child != nil && child != previous {
				// A deployment replaced the child: its uptime starts over, and the
				// restart neither waits nor counts as a crash. A different artifact
				// is also a new trial, see deployed.
				childSince = s.options.Now()
				if before != (deployed{current.Digest, currentEngine, currentVersion}) {
					retryDelay = s.options.RetryMin
				}
			}
		case exitErr := <-child.done:
			// Only a child that died without being asked to is seen here: every
			// deliberate stop (a deployment, a rollback, shutdown) goes through
			// stop() inside handleApply or the ctx branch and never reaches this
			// receive. That is also what keeps deployments out of the backoff.
			child = nil
			if s.options.Now().Sub(childSince) >= s.options.StableAfter {
				retryDelay = s.options.RetryMin
			}
			if ctx.Err() == nil {
				s.noteUnexpectedExit(exitErr)
			}
			// A core that died on its own never passes through stop(), so the
			// handle is dropped here. Without this the supervisor would keep
			// naming a process the kernel is free to recycle.
			s.clearHandle()
			s.setDegraded("core exited: " + processExitDetail(exitErr))
			timer := s.options.NewTimer(jitterDelay(retryDelay, s.options.Rand))
			select {
			case <-ctx.Done():
				if !timer.Stop() {
					<-timer.C
				}
			case request := <-s.apply:
				if !timer.Stop() {
					<-timer.C
				}
				before := deployed{current.Digest, currentEngine, currentVersion}
				current, currentEngine, currentBinary, currentVersion, child = s.handleApply(ctx, request, current, currentEngine, currentBinary, currentVersion, child, configPath)
				if child != nil {
					// The interrupted wait never elapsed, so a redeployment of the
					// same artifact leaves retryDelay alone: resetting it would hand
					// a flapping core a free fast restart on every sync round.
					childSince = s.options.Now()
					if before != (deployed{current.Digest, currentEngine, currentVersion}) {
						retryDelay = s.options.RetryMin
					}
				}
			case <-timer.C:
				retryDelay = nextBackoff(retryDelay, s.options.RetryMax)
			}
		}
	}
}

// deployed identifies what the supervisor is running, for one question only:
// did an apply put something DIFFERENT in place? The backoff is evidence about
// one artifact on one core build. A new artifact (the operator fixed the
// configuration, or the panel pushed a roster change) is a new trial and starts
// again at RetryMin; otherwise one early crash of a freshly fixed core would
// wait out the maximum its broken predecessor earned. Re-applying the SAME
// artifact proves nothing and forgives nothing, which matters because the
// runtime does exactly that on every sync round while the core is degraded.
// A rolled-back apply leaves the old identity in place, so it does not reset.
type deployed struct {
	digest, engine, version string
}

func (s *Supervisor) handleApply(
	runCtx context.Context,
	request applyRequest,
	current agentcore.Artifact,
	currentEngine string,
	currentBinary string,
	currentVersion string,
	child *managedProcess,
	configPath string,
) (agentcore.Artifact, string, string, string, *managedProcess) {
	finish := func(err error) (agentcore.Artifact, string, string, string, *managedProcess) {
		s.holdAssets(current.Assets)
		request.done <- err
		return current, currentEngine, currentBinary, currentVersion, child
	}
	deployment := request.deployment
	// Before anything else, and before the early return: the data is here, so a
	// file lost or damaged under a running core is put back now.
	if err := agentcore.WriteAssets(s.assetDirectory(), deployment.Artifact.Assets); err != nil {
		return finish(err)
	}
	// A SECOND COPY BESIDE THE CORE, where Xray looks when it is given no
	// directory. An agent rolled back to a release from before source sets
	// checks the stored compiled configuration with the core BEFORE it reads
	// any policy, without XRAY_LOCATION_ASSET; a core that cannot open the file
	// then fails that check, which is fatal, on every start. With the copy it
	// starts, keeps enforcing the rule, and refuses the new policy fields when
	// it next compiles. A failure here is reported by EnsureAssets, which the
	// runtime calls after every deployment and convergence.
	_ = agentcore.WriteAssets(filepath.Dir(deployment.BinaryPath), deployment.Artifact.Assets)
	if deployment.Artifact.Digest == current.Digest && deployment.Engine == currentEngine && deployment.BinaryPath == currentBinary &&
		deployment.Version == currentVersion && child != nil {
		current.Assets = deployment.Artifact.Assets
		return finish(nil)
	}
	oldConfig := append([]byte(nil), current.Config...)
	oldDigest := current.Digest
	oldAssets := current.Assets
	oldEngine := currentEngine
	oldBinary := currentBinary
	oldVersion := currentVersion
	if err := installCandidate(s.options.StateDir, request.candidate, oldConfig); err != nil {
		return finish(fmt.Errorf("install core config: %w", err))
	}
	current = deployment.Artifact
	s.setDigest(current.Digest)
	if child != nil {
		if err := s.stop(child); err != nil {
			if rollbackErr := restoreConfig(s.options.StateDir, oldConfig); rollbackErr != nil {
				err = errors.Join(err, fmt.Errorf("restore previous config: %w", rollbackErr))
			}
			current = agentcore.Artifact{Config: oldConfig, Digest: oldDigest, Assets: oldAssets}
			currentEngine = oldEngine
			currentBinary = oldBinary
			currentVersion = oldVersion
			s.setDigest(oldDigest)
			s.setDegraded(err.Error())
			return finish(err)
		}
		child = nil
	}
	started, err := s.start(runCtx, request.ctx, deployment.Engine, deployment.BinaryPath, configPath, current)
	if err == nil {
		child = started
		currentEngine = deployment.Engine
		currentBinary = deployment.BinaryPath
		currentVersion = deployment.Version
		s.setDeployment(currentEngine, currentBinary, currentVersion, current.Digest)
		s.setRunning("")
		s.pruneAssets(deployment.BinaryPath, current.Config)
		return finish(nil)
	}

	applyErr := fmt.Errorf("start candidate core config: %w", err)
	if restoreErr := restoreConfig(s.options.StateDir, oldConfig); restoreErr != nil {
		applyErr = errors.Join(applyErr, fmt.Errorf("restore previous config: %w", restoreErr))
		current = agentcore.Artifact{}
		s.setDigest("")
		s.setDegraded(applyErr.Error())
		return finish(applyErr)
	}
	current = agentcore.Artifact{Config: oldConfig, Digest: oldDigest, Assets: oldAssets}
	currentEngine = oldEngine
	currentBinary = oldBinary
	currentVersion = oldVersion
	s.setDigest(oldDigest)
	if len(oldConfig) != 0 {
		rolledBack, rollbackErr := s.start(runCtx, runCtx, oldEngine, oldBinary, configPath, current)
		if rollbackErr != nil {
			applyErr = errors.Join(applyErr, fmt.Errorf("start rollback core config: %w", rollbackErr))
		} else {
			child = rolledBack
		}
	}
	s.setDegraded(applyErr.Error())
	return finish(applyErr)
}

// EnsureAssets implements agentcore.Supervisor. The copy beside the core is
// restored too, and a failure to write it is returned like any other.
func (s *Supervisor) EnsureAssets(context.Context) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.mu.RLock()
	assets, binary := s.assets, s.activeBinary
	s.mu.RUnlock()
	if len(assets) == 0 {
		return nil
	}
	var failed []error
	if err := s.keeper.Keep(s.assetDirectory(), assets); err != nil {
		failed = append(failed, fmt.Errorf("source set file: %w", err))
	}
	if err := s.keeper.Keep(filepath.Dir(binary), assets); err != nil {
		failed = append(failed, fmt.Errorf("source set file copy beside the core: %w", err))
	}
	return errors.Join(failed...)
}

func (s *Supervisor) holdAssets(assets []agentcore.Asset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.assets = assets
}

// loadAssets reads the data of the files a configuration from disk names, from
// the state directory or else the copy beside the core. Nil when neither is
// intact; the start then fails for the missing file.
func (s *Supervisor) loadAssets(config []byte, binary string) []agentcore.Asset {
	names := agentcore.ReferencedAssets(config)
	if len(names) == 0 {
		return nil
	}
	for _, directory := range []string{s.assetDirectory(), filepath.Dir(binary)} {
		if assets, err := agentcore.LoadAssets(directory, names); err == nil {
			return assets
		}
	}
	return nil
}

func (s *Supervisor) assetDirectory() string {
	return AssetDirectory(s.options.StateDir)
}

// pruneAssets drops the files neither stored configuration names. If the
// previous one cannot be read, nothing is removed.
func (s *Supervisor) pruneAssets(binary string, current []byte) {
	previous, err := readRegularFile(filepath.Join(s.options.StateDir, previousConfigName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return
	}
	agentcore.PruneAssets(s.assetDirectory(), current, previous)
	beside := filepath.Dir(binary)
	agentcore.PruneAssets(beside, current, previous)
	if s.options.CopyDirectories == nil {
		return
	}
	// Copies serve only the configuration an agent would start from, which the
	// running core's directory holds: other versions' directories, and every
	// Xray one once the node runs sing-box, need none.
	for _, directory := range s.options.CopyDirectories() {
		if directory != beside {
			agentcore.PruneAssets(directory)
		}
	}
}

// withAssets gives command the files artifact's configuration names, written
// from the artifact if it carries them and verified either way. A
// configuration that names none keeps the environment it always had.
func withAssets(command *exec.Cmd, directory string, artifact agentcore.Artifact) error {
	names := agentcore.ReferencedAssets(artifact.Config)
	if len(names) == 0 {
		return nil
	}
	if err := agentcore.WriteAssets(directory, artifact.Assets); err != nil {
		return err
	}
	if err := agentcore.CheckAssets(directory, names); err != nil {
		return err
	}
	command.Env = agentcore.AssetEnvironment(os.Environ(), directory)
	return nil
}

func (s *Supervisor) validateCandidate(ctx context.Context, deployment agentcore.Deployment, path string) error {
	binary := deployment.BinaryPath
	commandSpec, err := resolveCommand(s.options.Commands, deployment.Engine)
	if err != nil {
		return err
	}
	checkCtx, cancel := context.WithTimeout(ctx, s.options.CheckTimeout)
	defer cancel()
	command := exec.CommandContext(checkCtx, binary, commandSpec.ValidateArgs(path)...)
	configureCommand(command)
	if len(agentcore.ReferencedAssets(deployment.Artifact.Config)) != 0 {
		scratch, err := os.MkdirTemp(s.options.StateDir, assetCheckPattern)
		if err != nil {
			return fmt.Errorf("create asset check directory: %w", err)
		}
		defer os.RemoveAll(scratch)
		// A missing file is this node's fault, not the configuration's, so it
		// is reported before the core can reject anything.
		if err := withAssets(command, scratch, deployment.Artifact); err != nil {
			return fmt.Errorf("validate core config: %w", err)
		}
	}
	output := &limitBuffer{remaining: maxCommandOutput}
	command.Stdout = output
	command.Stderr = output
	if err := command.Run(); err != nil {
		if checkCtx.Err() != nil {
			return fmt.Errorf("validate core config: %w", checkCtx.Err())
		}
		// A positive exit code is the core saying no. A signal (an OOM kill, an
		// operator's kill) leaves no exit code and says nothing about the file.
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.Exited() && exited.ExitCode() > 0 {
			return fmt.Errorf("validate core config: %w: %w: %s", ErrCandidateRejected, err, strings.TrimSpace(output.String()))
		}
		return fmt.Errorf("validate core config: %w: %s", err, strings.TrimSpace(output.String()))
	}
	return nil
}

func (s *Supervisor) start(runCtx, waitCtx context.Context, engine, binary, configPath string, artifact agentcore.Artifact) (*managedProcess, error) {
	commandSpec, err := resolveCommand(s.options.Commands, engine)
	if err != nil {
		return nil, err
	}
	s.setStarting()
	command := exec.CommandContext(runCtx, binary, commandSpec.RunArgs(configPath)...)
	configureCommand(command)
	command.Stdout = s.options.Stdout
	command.Stderr = s.options.Stderr
	// Fail closed: a core is never started without a file its rules need.
	if err := withAssets(command, s.assetDirectory(), artifact); err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	s.noteStart()
	child := &managedProcess{command: command, done: make(chan error, 1)}
	go waitProcess(command, child.done)
	timer := time.NewTimer(s.options.StartGrace)
	defer timer.Stop()
	select {
	case err := <-child.done:
		if waitCtx.Err() == nil && runCtx.Err() == nil {
			s.noteUnexpectedExit(err)
		}
		return nil, errors.New("exited during startup: " + processExitDetail(err))
	case <-waitCtx.Done():
		_ = s.stop(child)
		return nil, waitCtx.Err()
	case <-runCtx.Done():
		_ = s.stop(child)
		return nil, runCtx.Err()
	case <-timer.C:
		// THE TIMER FIRING DOES NOT MEAN THE CHILD IS ALIVE, and a select cannot
		// be asked which of two ready cases it prefers — it picks at random. A
		// core that exited as the grace period ended left BOTH this case and the
		// exit case ready, so the same input was accepted or refused depending on
		// which one the runtime happened to take. That is a crashing core handed a
		// handle as though it had started, roughly whenever the scheduler felt
		// like it.
		//
		// So the exit is checked AGAIN here, unselectively, and the refusal wins.
		// A child that dies in the window this still misses is caught by the
		// supervisor loop, which observes the exit and marks the process degraded
		// — but the ANSWER stops being a coin toss, and the direction it is
		// settled in is the safe one.
		select {
		case err := <-child.done:
			return nil, errors.New("exited during startup: " + processExitDetail(err))
		default:
		}
		// Recorded only once the child has survived its grace period, so a core
		// that died during startup never publishes a handle it never had.
		s.recordHandle(command.Process.Pid)
		return child, nil
	}
}

func waitProcess(command *exec.Cmd, done chan<- error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			done <- fmt.Errorf("wait process panic: %v", recovered)
		}
	}()
	done <- command.Wait()
}

func (s *Supervisor) stop(child *managedProcess) error {
	if child == nil || child.command.Process == nil {
		return nil
	}
	// Every termination path routes through here — a config switch, a cancelled
	// context, a failed start — so this is the one place the handle has to be
	// dropped. Deferred rather than repeated on each return: there are two exits
	// below and a third would silently keep publishing a dead process's identity.
	defer s.clearHandle()
	if err := signalProcess(child.command); err != nil && !processGone(err) {
		return fmt.Errorf("signal core process: %w", err)
	}
	timer := time.NewTimer(s.options.StopTimeout)
	defer timer.Stop()
	select {
	case <-child.done:
		return nil
	case <-timer.C:
		if err := killProcess(child.command); err != nil && !processGone(err) {
			return fmt.Errorf("kill core process: %w", err)
		}
		<-child.done
		return nil
	}
}

func (s *Supervisor) setStarting() {
	s.updateStatus(func(status *agentcore.Status) { status.State = agentcore.ProcessStarting })
}

func (s *Supervisor) setRunning(lastError string) {
	s.updateStatus(func(status *agentcore.Status) {
		status.State = agentcore.ProcessRunning
		status.LastError = lastError
	})
}

func (s *Supervisor) setDegraded(lastError string) {
	s.updateStatus(func(status *agentcore.Status) {
		status.State = agentcore.ProcessDegraded
		status.LastError = lastError
	})
}

func (s *Supervisor) setStopped(lastError string) {
	s.updateStatus(func(status *agentcore.Status) {
		status.State = agentcore.ProcessStopped
		status.LastError = lastError
	})
}

func (s *Supervisor) setDigest(digest string) {
	s.updateStatus(func(status *agentcore.Status) { status.ConfigDigest = digest })
}

func (s *Supervisor) setDeployment(engine, binary, version, digest string) {
	s.mu.Lock()
	s.activeEngine = engine
	s.activeBinary = binary
	s.status.Engine = engine
	s.status.Version = version
	s.status.BinaryPath = binary
	s.status.ConfigDigest = digest
	s.status.LastChangedAt = s.options.Now().UTC()
	s.mu.Unlock()
}

func (s *Supervisor) noteStart() {
	s.mu.Lock()
	if s.launches > 0 {
		s.status.RestartCount++
	}
	s.launches++
	s.status.LastChangedAt = s.options.Now().UTC()
	s.status.StartedAt = s.status.LastChangedAt
	s.mu.Unlock()
}

// Only an exit observed while we expected the child to remain alive counts.
// stop() consumes deliberate exits itself, including deployments and rollback.
func (s *Supervisor) noteUnexpectedExit(err error) {
	detail := processExitDetail(err)
	s.mu.Lock()
	s.status.UnexpectedExitCount++
	s.status.LastUnexpectedExitAt = s.options.Now().UTC()
	s.status.LastUnexpectedExit = detail
	s.mu.Unlock()
	if s.options.OnUnexpectedExit != nil {
		s.options.OnUnexpectedExit(errors.New(detail))
	}
}

func (s *Supervisor) updateStatus(update func(*agentcore.Status)) {
	s.mu.Lock()
	previous := s.status.State
	update(&s.status)
	s.status.LastChangedAt = s.options.Now().UTC()
	next, restarts := s.status.State, s.status.RestartCount
	s.mu.Unlock()
	s.recordStateChange(previous, next, restarts)
}

// recordStateChange reports a lifecycle transition, outside the lock.
//
// THE SUPERVISOR'S MUTEX IS NOT HELD ACROSS THIS. Recording is a diagnostic
// concern, and calling into another subsystem while holding the lock the rest of
// the core depends on is how a deadlock gets built later. The values it needs
// are read under the lock and passed by value instead.
func (s *Supervisor) recordStateChange(previous, next agentcore.ProcessState, restarts uint64) {
	if previous == next {
		return
	}
	switch next {
	case agentcore.ProcessRunning:
		// A TRANSITION INTO RUNNING AFTER A RESTART IS A RESTART. The counter is
		// what separates the two, and an operator reading the list wants to see
		// that difference: a core that came back is not a core that started.
		if restarts > 0 {
			nodeevent.Record(s.options.Events, protocol.DiagnosticsEventCoreRestarted,
				protocol.DiagnosticsSeverityInfo, fmt.Sprintf("core started again, %d total restarts (including deployments)", restarts))
			return
		}
		nodeevent.Record(s.options.Events, protocol.DiagnosticsEventCoreStarted, protocol.DiagnosticsSeverityInfo, "core started")
	case agentcore.ProcessStopped:
		nodeevent.Record(s.options.Events, protocol.DiagnosticsEventCoreStopped, protocol.DiagnosticsSeverityInfo, "core stopped")
	}
}

func (s *Supervisor) stoppedError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.runErr != nil {
		return fmt.Errorf("core supervisor stopped: %w", s.runErr)
	}
	return errors.New("core supervisor stopped")
}

func processExitDetail(err error) string {
	if err == nil {
		return "without an error status"
	}
	return err.Error()
}

func validateArtifact(artifact agentcore.Artifact) error {
	if len(artifact.Config) == 0 {
		return errors.New("core config is empty")
	}
	digest := sha256.Sum256(artifact.Config)
	want := hex.EncodeToString(digest[:])
	if artifact.Digest != want {
		return fmt.Errorf("core config digest mismatch: got %q, want %q", artifact.Digest, want)
	}
	return nil
}

func validateDeployment(deployment agentcore.Deployment) error {
	if err := validateArtifact(deployment.Artifact); err != nil {
		return err
	}
	if !filepath.IsAbs(deployment.BinaryPath) {
		return errors.New("deployment core binary path must be absolute")
	}
	if strings.TrimSpace(deployment.Engine) == "" || strings.TrimSpace(deployment.Engine) != deployment.Engine {
		return errors.New("deployment core engine is required and must be canonical")
	}
	info, err := os.Stat(deployment.BinaryPath)
	if err != nil {
		return fmt.Errorf("inspect deployment core binary: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("deployment core binary must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return errors.New("deployment core binary must be executable")
	}
	if strings.TrimSpace(deployment.Version) == "" {
		return errors.New("deployment core version is required")
	}
	return nil
}

func resolveCommand(resolve CommandResolver, engine string) (Command, error) {
	command, err := resolve(engine)
	if err != nil {
		return Command{}, err
	}
	if command.RunArgs == nil || command.ValidateArgs == nil {
		return Command{}, fmt.Errorf("core engine %q has incomplete command builders", engine)
	}
	return command, nil
}

func artifactFromConfig(config []byte) agentcore.Artifact {
	if len(config) == 0 {
		return agentcore.Artifact{}
	}
	digest := sha256.Sum256(config)
	return agentcore.Artifact{Config: config, Digest: hex.EncodeToString(digest[:])}
}

func writeCandidate(directory string, config []byte) (string, error) {
	file, err := os.CreateTemp(directory, ".candidate-*.json")
	if err != nil {
		return "", fmt.Errorf("create candidate config: %w", err)
	}
	path := file.Name()
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if err = file.Chmod(0o600); err == nil {
		_, err = file.Write(config)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	closed = true
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return "", fmt.Errorf("write candidate config: %w", err)
	}
	return path, nil
}

func installCandidate(directory, candidate string, oldConfig []byte) error {
	if len(oldConfig) != 0 {
		if err := writeAtomic(filepath.Join(directory, previousConfigName), oldConfig); err != nil {
			return fmt.Errorf("preserve previous config: %w", err)
		}
	}
	if err := replaceFile(candidate, filepath.Join(directory, currentConfigName)); err != nil {
		return err
	}
	return syncDirectory(directory)
}

func restoreConfig(directory string, oldConfig []byte) error {
	current := filepath.Join(directory, currentConfigName)
	if len(oldConfig) == 0 {
		if err := os.Remove(current); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syncDirectory(directory)
	}
	return writeAtomic(current, oldConfig)
}

func writeAtomic(path string, contents []byte) (err error) {
	directory := filepath.Dir(path)
	file, err := os.CreateTemp(directory, ".atomic-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		_ = file.Close()
		_ = os.Remove(temporary)
	}()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(contents); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := replaceFile(temporary, path); err != nil {
		return err
	}
	return syncDirectory(directory)
}

func readRegularFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.ReadFile(path)
}

// jitterDelay is "equal jitter": half the delay is kept as a floor and the
// other half is randomised, so the wait lies in [delay/2, delay). A fleet of
// nodes whose cores died together (a shared bad config push, a host-wide memory
// squeeze) would otherwise restart in lockstep and hit the same upstream limit
// again at the same instant, while a floor of delay/2 keeps the backoff from
// collapsing toward zero the way full jitter can.
func jitterDelay(delay time.Duration, draw func(int64) int64) time.Duration {
	half := int64(delay / 2)
	if half <= 0 {
		return delay
	}
	return time.Duration(half + draw(half))
}

func nextBackoff(current, maximum time.Duration) time.Duration {
	if current >= maximum/2 {
		return maximum
	}
	return current * 2
}

type limitBuffer struct {
	buffer    bytes.Buffer
	remaining int
}

func (b *limitBuffer) Write(contents []byte) (int, error) {
	length := len(contents)
	if b.remaining > 0 {
		write := contents
		if len(write) > b.remaining {
			write = write[:b.remaining]
		}
		_, _ = b.buffer.Write(write)
		b.remaining -= len(write)
	}
	return length, nil
}

func (b *limitBuffer) String() string { return b.buffer.String() }

var _ agentcore.Supervisor = (*Supervisor)(nil)

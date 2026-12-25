package process

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

// Every helper launch starts a fresh copy of the race-instrumented test binary.
// Its runtime initialization can exceed one second on shared CI runners, so
// keep a bounded but realistic process-level deadline. Functional hangs still
// fail quickly while `go test -race ./...` remains a valid release gate.
const testProcessTimeout = 5 * time.Second

func TestSupervisorHelperProcess(t *testing.T) {
	if os.Getenv("PSP_NODE_PROCESS_HELPER") != "1" {
		return
	}
	separator := -1
	for i, argument := range os.Args {
		if argument == "--" {
			separator = i
			break
		}
	}
	if separator < 0 || len(os.Args) != separator+3 {
		os.Exit(90)
	}
	action, configPath := os.Args[separator+1], os.Args[separator+2]
	config, err := os.ReadFile(configPath)
	if err != nil {
		os.Exit(91)
	}
	if strings.Contains(string(config), "requires-next") && action != "check-next" && action != "run-next" {
		os.Exit(93)
	}
	// A core that reads a source set finds it where the environment says, or
	// refuses the configuration, as Xray does.
	for _, name := range agentcore.ReferencedAssets(config) {
		if err := agentcore.CheckAssets(os.Getenv("XRAY_LOCATION_ASSET"), []string{name}); err != nil {
			os.Exit(94)
		}
	}
	if strings.Contains(string(config), "operator-assets") && os.Getenv("XRAY_LOCATION_ASSET") != "/operator" {
		os.Exit(95)
	}
	switch action {
	case "check", "check-next":
		if strings.Contains(string(config), "self-kill") {
			// Dies to a signal, as an out-of-memory kill or an operator's kill does.
			self, _ := os.FindProcess(os.Getpid())
			_ = self.Kill()
			time.Sleep(testProcessTimeout)
			os.Exit(0)
		}
		if strings.Contains(string(config), "invalid") {
			_, _ = os.Stderr.WriteString("synthetic validation failure")
			os.Exit(2)
		}
		os.Exit(0)
	case "run", "run-next":
		if strings.Contains(string(config), "crash") {
			os.Exit(3)
		}
		stopping := make(chan os.Signal, 1)
		signal.Notify(stopping, os.Interrupt)
		<-stopping
		os.Exit(0)
	default:
		os.Exit(92)
	}
}

func TestSupervisorAppliesIdempotentlyAndRestartsOnce(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	first := testArtifact("good-one")
	if err := supervisor.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	status := supervisor.Status()
	if status.State != agentcore.ProcessRunning || status.ConfigDigest != first.Digest || status.RestartCount != 0 {
		t.Fatalf("unexpected first status: %#v", status)
	}
	if err := supervisor.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if got := supervisor.Status().RestartCount; got != 0 {
		t.Fatalf("idempotent apply restarted core %d times", got)
	}

	second := testArtifact("good-two")
	if err := supervisor.Apply(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	status = supervisor.Status()
	if status.State != agentcore.ProcessRunning || status.ConfigDigest != second.Digest || status.RestartCount != 1 {
		t.Fatalf("unexpected replacement status: %#v", status)
	}
	assertCurrentConfig(t, supervisor.options.StateDir, second.Config)
	shutdownSupervisor(t, cancel, runDone)
}

// A collector asks the supervisor which process the core is. The answer has to
// be tied to the child's actual lifetime rather than set once and never
// cleared: a handle that outlives its process sends the collector looking for a
// PID the kernel is free to recycle, and a handle that lags a replacement sends
// it to the process the core used to be.
func TestSupervisorPublishesAProcessHandleForTheRunningCoreOnly(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)

	if _, running := supervisor.ProcessHandle(); running {
		t.Fatal("a handle was published before any core was applied")
	}

	first := testArtifact("good-one")
	if err := supervisor.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	handle, running := supervisor.ProcessHandle()
	if !running {
		t.Fatal("no handle was published for a running core")
	}
	if handle.PID <= 0 {
		t.Fatalf("handle carries no process identity: %#v", handle)
	}
	// The start time is what makes the handle checkable, and it does not exist
	// off Linux — so this asserts the platform's own contract rather than a
	// number only one platform can produce.
	if goruntime.GOOS == "linux" && !handle.Verifiable() {
		t.Fatalf("a Linux handle must be verifiable: %#v", handle)
	}

	if err := supervisor.Apply(t.Context(), testArtifact("good-two")); err != nil {
		t.Fatal(err)
	}
	replaced, running := supervisor.ProcessHandle()
	if !running {
		t.Fatal("no handle was published after a core replacement")
	}
	if replaced.PID == handle.PID {
		t.Fatalf("the handle still names the replaced process %d", handle.PID)
	}

	shutdownSupervisor(t, cancel, runDone)
	if _, running := supervisor.ProcessHandle(); running {
		t.Fatal("the handle outlived the core it named")
	}
}

func TestSupervisorValidationFailureLeavesCurrentProcessUntouched(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	good := testArtifact("good")
	if err := supervisor.Apply(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	before := supervisor.Status()
	if err := supervisor.Apply(t.Context(), testArtifact("invalid")); err == nil || !strings.Contains(err.Error(), "synthetic validation failure") {
		t.Fatalf("validation error = %v", err)
	}
	after := supervisor.Status()
	if after.State != agentcore.ProcessRunning || after.ConfigDigest != before.ConfigDigest || after.RestartCount != before.RestartCount {
		t.Fatalf("validation failure changed running state: before=%#v after=%#v", before, after)
	}
	assertCurrentConfig(t, supervisor.options.StateDir, good.Config)
	shutdownSupervisor(t, cancel, runDone)
}

// A policy is blamed for a failed deployment only when the core itself said no.
// ErrCandidateRejected is that evidence: the check ran to completion and exited
// non-zero. Everything else a failed deployment can be (no binary, a timeout, a
// core that dies after starting) says nothing about the configuration.
func TestSupervisorMarksOnlyANonZeroCheckExitAsACandidateRejection(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, runDone)
	if err := supervisor.Apply(t.Context(), testArtifact("good")); err != nil {
		t.Fatal(err)
	}
	notExecutable := filepath.Join(t.TempDir(), "core")
	if err := os.WriteFile(notExecutable, []byte("not a binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		deploy   func() error
		rejected bool
	}{
		{name: "check exits non-zero", rejected: true, deploy: func() error {
			return supervisor.Apply(t.Context(), testArtifact("invalid"))
		}},
		{name: "check cannot be executed", deploy: func() error {
			return supervisor.Deploy(t.Context(), agentcore.Deployment{
				Artifact: testArtifact("good-two"), Engine: "test", BinaryPath: notExecutable, Version: "test-2",
			})
		}},
		{name: "check is killed by a signal", deploy: func() error {
			return supervisor.Apply(t.Context(), testArtifact("self-kill"))
		}},
		{name: "check times out", deploy: func() error {
			timed := newTestSupervisorWithOptions(t, func(options *Options) { options.CheckTimeout = time.Nanosecond })
			return timed.Apply(t.Context(), testArtifact("good-three"))
		}},
		{name: "core exits during startup", deploy: func() error {
			return supervisor.Apply(t.Context(), testArtifact("crash"))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.deploy()
			if err == nil {
				t.Fatal("deployment unexpectedly succeeded")
			}
			if got := errors.Is(err, ErrCandidateRejected); got != test.rejected {
				t.Fatalf("errors.Is(ErrCandidateRejected) = %v, want %v: %v", got, test.rejected, err)
			}
		})
	}
	err := supervisor.Apply(t.Context(), testArtifact("invalid"))
	if err == nil || !strings.Contains(err.Error(), "synthetic validation failure") {
		t.Fatalf("the core's own message must survive the marking: %v", err)
	}
}

func TestSupervisorValidateChecksACandidateWithoutDeployingIt(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, runDone)
	good := testArtifact("good")
	if err := supervisor.Apply(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	before := supervisor.Status()
	deployment := func(artifact agentcore.Artifact) agentcore.Deployment {
		return agentcore.Deployment{Artifact: artifact, Engine: "test", BinaryPath: mustAbs(t, os.Args[0]), Version: "test"}
	}
	if err := supervisor.Validate(t.Context(), deployment(testArtifact("fine-but-different"))); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Validate(t.Context(), deployment(testArtifact("invalid"))); !errors.Is(err, ErrCandidateRejected) {
		t.Fatalf("validate error = %v, want a candidate rejection", err)
	}
	after := supervisor.Status()
	if after != before {
		t.Fatalf("validation changed the running core: before=%#v after=%#v", before, after)
	}
	assertCurrentConfig(t, supervisor.options.StateDir, good.Config)
}

func TestSupervisorRollsBackCandidateThatExitsDuringStartup(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	good := testArtifact("good")
	if err := supervisor.Apply(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	err := supervisor.Apply(t.Context(), testArtifact("crash"))
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("apply error = %v", err)
	}
	status := supervisor.Status()
	if status.State != agentcore.ProcessDegraded || status.ConfigDigest != good.Digest {
		t.Fatalf("rollback status = %#v", status)
	}
	if status.LastError == "" {
		t.Fatal("rollback failure was not surfaced")
	}
	assertCurrentConfig(t, supervisor.options.StateDir, good.Config)
	shutdownSupervisor(t, cancel, runDone)
}

func TestSupervisorSwitchesVersionAndRollsBackBinaryIdentity(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	first := testArtifact("good-one")
	if err := supervisor.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second := testArtifact("good-two")
	if err := supervisor.Deploy(t.Context(), agentcore.Deployment{
		Artifact: second, Engine: "test", BinaryPath: mustAbs(t, os.Args[0]), Version: "test-2",
	}); err != nil {
		t.Fatal(err)
	}
	if status := supervisor.Status(); status.State != agentcore.ProcessRunning || status.Version != "test-2" || status.ConfigDigest != second.Digest {
		t.Fatalf("switched status = %#v", status)
	}
	third := testArtifact("good-three")
	if err := supervisor.Apply(t.Context(), third); err != nil {
		t.Fatal(err)
	}
	if status := supervisor.Status(); status.Version != "test-2" || status.ConfigDigest != third.Digest {
		t.Fatalf("plain apply lost active version: %#v", status)
	}

	err := supervisor.Deploy(t.Context(), agentcore.Deployment{
		Artifact: testArtifact("crash"), Engine: "test", BinaryPath: mustAbs(t, os.Args[0]), Version: "test-3",
	})
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("failed switch error = %v", err)
	}
	status := supervisor.Status()
	if status.State != agentcore.ProcessDegraded || status.Version != "test-2" || status.ConfigDigest != third.Digest {
		t.Fatalf("failed switch did not restore prior identity: %#v", status)
	}
	assertCurrentConfig(t, supervisor.options.StateDir, third.Config)
	shutdownSupervisor(t, cancel, runDone)
}

func TestSupervisorSwitchesEngineAndRollsBackDeploymentIdentity(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	first := testArtifact("good-one")
	if err := supervisor.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second := testArtifact("requires-next")
	if err := supervisor.Deploy(t.Context(), agentcore.Deployment{
		Artifact: second, Engine: "test-next", BinaryPath: mustAbs(t, os.Args[0]), Version: "next-1",
	}); err != nil {
		t.Fatal(err)
	}
	if status := supervisor.Status(); status.Engine != "test-next" || status.Version != "next-1" ||
		status.State != agentcore.ProcessRunning || status.ConfigDigest != second.Digest {
		t.Fatalf("switched status = %#v", status)
	}

	err := supervisor.Deploy(t.Context(), agentcore.Deployment{
		Artifact: testArtifact("crash"), Engine: "test", BinaryPath: mustAbs(t, os.Args[0]), Version: "test-2",
	})
	if err == nil || !strings.Contains(err.Error(), "exited during startup") {
		t.Fatalf("failed switch error = %v", err)
	}
	if status := supervisor.Status(); status.Engine != "test-next" || status.Version != "next-1" ||
		status.State != agentcore.ProcessDegraded || status.ConfigDigest != second.Digest {
		t.Fatalf("failed switch did not restore prior identity: %#v", status)
	}
	shutdownSupervisor(t, cancel, runDone)
}

func TestSupervisorApplyRequiresRunningLoop(t *testing.T) {
	supervisor := newTestSupervisor(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := supervisor.Apply(ctx, testArtifact("good")); err == nil {
		t.Fatal("apply unexpectedly succeeded without Run")
	}
}

func TestSupervisorRejectsDigestMismatchBeforeValidation(t *testing.T) {
	supervisor := newTestSupervisor(t)
	artifact := testArtifact("good")
	artifact.Digest = strings.Repeat("0", 64)
	if err := supervisor.Apply(t.Context(), artifact); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("error = %v", err)
	}
}

func TestSupervisorRefusesUnconfirmedInitialConfig(t *testing.T) {
	supervisor := newTestSupervisorWithOptions(t, func(options *Options) {
		options.RequireInitialConfigDigest = true
	})
	if err := os.WriteFile(filepath.Join(supervisor.options.StateDir, currentConfigName), []byte("orphaned"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	t.Cleanup(func() { shutdownSupervisor(t, cancel, done) })
	time.Sleep(80 * time.Millisecond)
	status := supervisor.Status()
	if status.State != agentcore.ProcessDegraded || status.ConfigDigest != "" {
		t.Fatalf("unconfirmed startup status = %#v", status)
	}
	if err := supervisor.Apply(t.Context(), testArtifact("good")); err != nil {
		t.Fatal(err)
	}
	if status := supervisor.Status(); status.State != agentcore.ProcessRunning {
		t.Fatalf("confirmed apply status = %#v", status)
	}
}

func TestSupervisorRestartsOnlyConfirmedInitialConfig(t *testing.T) {
	artifact := testArtifact("confirmed")
	supervisor := newTestSupervisorWithOptions(t, func(options *Options) {
		options.RequireInitialConfigDigest = true
		options.InitialConfigDigest = artifact.Digest
	})
	if err := os.WriteFile(filepath.Join(supervisor.options.StateDir, currentConfigName), artifact.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	t.Cleanup(func() { shutdownSupervisor(t, cancel, done) })
	deadline := time.Now().Add(testProcessTimeout)
	for time.Now().Before(deadline) {
		status := supervisor.Status()
		if status.State == agentcore.ProcessRunning {
			if status.ConfigDigest != artifact.Digest {
				t.Fatalf("confirmed startup digest = %q", status.ConfigDigest)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("confirmed config did not start: %#v", supervisor.Status())
}

func startTestSupervisor(t *testing.T) (*Supervisor, context.CancelFunc, <-chan error) {
	t.Helper()
	supervisor := newTestSupervisor(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	select {
	case <-supervisor.ready:
	case <-time.After(testProcessTimeout):
		cancel()
		t.Fatal("supervisor did not start")
	}
	return supervisor, cancel, done
}

func newTestSupervisor(t *testing.T) *Supervisor {
	return newTestSupervisorWithOptions(t, nil)
}

func newTestSupervisorWithOptions(t *testing.T, customize func(*Options)) *Supervisor {
	t.Helper()
	t.Setenv("PSP_NODE_PROCESS_HELPER", "1")
	options := Options{
		Engine:   "test",
		Binary:   mustAbs(t, os.Args[0]),
		Version:  "test",
		StateDir: t.TempDir(),
		Commands: func(engine string) (Command, error) {
			if engine != "test" && engine != "test-next" {
				return Command{}, errors.New("unsupported test engine")
			}
			actionSuffix := ""
			if engine == "test-next" {
				actionSuffix = "-next"
			}
			return Command{
				RunArgs: func(configPath string) []string {
					return []string{"-test.run=^TestSupervisorHelperProcess$", "--", "run" + actionSuffix, configPath}
				},
				ValidateArgs: func(configPath string) []string {
					return []string{"-test.run=^TestSupervisorHelperProcess$", "--", "check" + actionSuffix, configPath}
				},
			}, nil
		},
		Stdout: io.Discard, Stderr: io.Discard,
		CheckTimeout: testProcessTimeout, StartGrace: 40 * time.Millisecond,
		StopTimeout: testProcessTimeout, RetryMin: 10 * time.Millisecond, RetryMax: 40 * time.Millisecond,
	}
	if customize != nil {
		customize(&options)
	}
	supervisor, err := NewSupervisor(options)
	if err != nil {
		t.Fatal(err)
	}
	return supervisor
}

func shutdownSupervisor(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testProcessTimeout):
		t.Fatal("supervisor did not stop")
	}
}

func testArtifact(config string) agentcore.Artifact {
	digest := sha256.Sum256([]byte(config))
	return agentcore.Artifact{Config: []byte(config), Digest: hex.EncodeToString(digest[:])}
}

func assertCurrentConfig(t *testing.T, directory string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(directory, currentConfigName))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("current config = %q, want %q", got, want)
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	absolute, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return absolute
}

func TestUnexpectedExitSurvivesRecoveryButDeploymentsDoNotCount(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	if err := supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Apply(t.Context(), testArtifact("good-two")); err != nil {
		t.Fatal(err)
	}
	if supervisor.Status().UnexpectedExitCount != 0 {
		t.Fatal("deployment counted as unexpected exit")
	}
	handle, ok := supervisor.ProcessHandle()
	if !ok {
		t.Fatal("missing process handle")
	}
	child, err := os.FindProcess(handle.PID)
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(testProcessTimeout)
	for time.Now().Before(deadline) {
		status := supervisor.Status()
		next, running := supervisor.ProcessHandle()
		if status.UnexpectedExitCount == 1 && status.State == agentcore.ProcessRunning && running && next.PID != handle.PID {
			if status.LastUnexpectedExitAt.IsZero() || status.LastUnexpectedExit == "" {
				t.Fatal("recovery erased exit evidence")
			}
			if err := supervisor.Apply(t.Context(), testArtifact("good-three")); err != nil {
				t.Fatal(err)
			}
			if supervisor.Status().UnexpectedExitCount != 1 {
				t.Fatal("subsequent deployment counted as failure")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("failed to observe unexpected exit and recovery: %+v", supervisor.Status())
}

// Counters are kept per core process, and the process is told apart by when
// it started. A status change that leaves the process running must not look
// like a new one: a stop that failed marks the core degraded, and reading that
// as a restart would add everything the process ever counted a second time.
func TestSupervisorStartTimeIdentifiesTheProcessNotItsStatus(t *testing.T) {
	supervisor, cancel, runDone := startTestSupervisor(t)
	if err := supervisor.Apply(t.Context(), testArtifact("good-one")); err != nil {
		t.Fatal(err)
	}
	started := supervisor.Status()
	if started.StartedAt.IsZero() {
		t.Fatal("a running core has no start time")
	}
	// What a failed stop leaves behind: the old digest again, degraded, and
	// the same process still running.
	time.Sleep(2 * time.Millisecond)
	supervisor.setDigest(started.ConfigDigest)
	supervisor.setDegraded("signal core process: operation not permitted")
	degraded := supervisor.Status()
	if !degraded.LastChangedAt.After(started.LastChangedAt) {
		t.Fatal("the status change was not recorded")
	}
	if !degraded.StartedAt.Equal(started.StartedAt) || degraded.RestartCount != started.RestartCount {
		t.Fatalf("a status change moved the process identity: started %v (restarts %d), now %v (restarts %d)",
			started.StartedAt, started.RestartCount, degraded.StartedAt, degraded.RestartCount)
	}

	time.Sleep(2 * time.Millisecond)
	if err := supervisor.Apply(t.Context(), testArtifact("good-two")); err != nil {
		t.Fatal(err)
	}
	if replaced := supervisor.Status(); !replaced.StartedAt.After(started.StartedAt) {
		t.Fatalf("a replaced core kept its start time: %v, was %v", replaced.StartedAt, started.StartedAt)
	}
	shutdownSupervisor(t, cancel, runDone)
}

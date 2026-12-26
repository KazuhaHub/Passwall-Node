package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/KazuhaHub/passwall-node/v4/internal/agent"
	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/install"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/process"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// assetRig is a runtime over the real supervisor and a core that is a shell
// script, converged once onto a configuration with one source set.
type assetRig struct {
	store      state.Store
	compiler   *compilerStub
	supervisor *process.Supervisor
	installer  *installerStub
	issues     []agent.LocalIssue
	stored     string // the file in the state directory
	beside     string // its copy beside the core
}

func newAssetRig(t *testing.T) *assetRig {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("the fake core is a shell script")
	}
	rig := &assetRig{store: openRuntimeStore(t)}
	coreDir, stateDir := t.TempDir(), t.TempDir()
	binary := filepath.Join(coreDir, "xray")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\n[ \"$1\" = check ] && exit 0\nexec sleep 60\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	listener := protocol.Listener{Key: protocol.NewListenerKey(1), Config: protocol.RawConfig(`{"protocol":"vless"}`)}
	saveRuntimeBody(t, rig.store, protocol.StreamConfig, protocol.ConfigBody{
		Core: protocol.CoreSelection{Engine: "xray", Version: "26.7.28"}, Listeners: []protocol.Listener{listener},
	})
	asset := agentcore.NewSourceAsset([]byte("ranges"))
	artifact := testArtifact(`{"sourceIP":["ext:` + asset.Name + `:S0"]}`)
	artifact.Assets = []agentcore.Asset{asset}
	rig.compiler = &compilerStub{artifact: artifact}
	rig.installer = &installerStub{result: install.Installation{Engine: "xray", Version: "26.7.28", BinaryPath: binary}}
	supervisor, err := process.NewSupervisor(process.Options{
		Engine: "xray", Version: "26.7.28", Binary: binary, StateDir: stateDir,
		Commands: func(string) (process.Command, error) {
			return process.Command{
				RunArgs:      func(string) []string { return []string{"run"} },
				ValidateArgs: func(string) []string { return []string{"check"} },
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	rig.supervisor = supervisor
	rig.stored = filepath.Join(process.AssetDirectory(stateDir), asset.Name)
	rig.beside = filepath.Join(coreDir, asset.Name)
	return rig
}

func (rig *assetRig) runtime(t *testing.T) *Runtime {
	t.Helper()
	runtime := newRuntimeForTest(t, rig.store, rig.compiler, rig.installer, rig.supervisor)
	runtime.issues = agent.IssueSinkFunc(func(_ context.Context, issue agent.LocalIssue) (bool, error) {
		rig.issues = append(rig.issues, issue)
		return true, nil
	})
	return runtime
}

func (rig *assetRig) intact(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := agentcore.CheckAssets(filepath.Dir(path), []string{filepath.Base(path)}); err != nil {
			t.Fatal(err)
		}
	}
}

// Nothing changed, so nothing is compiled or deployed; the files are still
// looked at, or one lost under a running core would be found only when that
// core next failed to start.
func TestAnIdleConvergeRestoresALostSourceSetWithoutRestartingTheCore(t *testing.T) {
	rig := newAssetRig(t)
	runtime := rig.runtime(t)
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	rig.intact(t, rig.stored, rig.beside)
	launches := rig.supervisor.Status().RestartCount
	for _, damage := range []func() error{
		func() error { return os.Remove(rig.stored) },
		func() error { return os.WriteFile(rig.beside, []byte("tampered"), 0o600) },
	} {
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		if err := runtime.NewRound().Finalize(t.Context()); err != nil {
			t.Fatal(err)
		}
		rig.intact(t, rig.stored, rig.beside)
	}
	if rig.compiler.calls != 1 {
		t.Fatalf("compiled %d times; the idle round was not exercised", rig.compiler.calls)
	}
	if status := rig.supervisor.Status(); status.State != agentcore.ProcessRunning || status.RestartCount != launches {
		t.Fatalf("the core was restarted: %#v", status)
	}
}

// A new runtime has no idle record: it compiles, finds the core already running
// that artifact, and must still look.
func TestAConvergeThatFindsTheArtifactRunningRestoresItsSourceSet(t *testing.T) {
	rig := newAssetRig(t)
	if err := rig.runtime(t).Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(rig.stored); err != nil {
		t.Fatal(err)
	}
	if err := rig.runtime(t).Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	rig.intact(t, rig.stored)
	if rig.installer.calls != 1 {
		t.Fatalf("installed %d times", rig.installer.calls)
	}
}

func TestACopyThatCannotBeWrittenIsReportedAndRetried(t *testing.T) {
	rig := newAssetRig(t)
	// Something is in the way, so the copy cannot be written.
	if err := os.MkdirAll(filepath.Join(rig.beside, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	runtime := rig.runtime(t)
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatalf("a copy for an older release must not fail the converge: %v", err)
	}
	if len(rig.issues) != 1 || string(rig.issues[0].Kind) != "source_set_file_failed" || !strings.Contains(rig.issues[0].Detail, "beside the core") {
		t.Fatalf("issues = %+v", rig.issues)
	}
	if err := os.RemoveAll(rig.beside); err != nil {
		t.Fatal(err)
	}
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	rig.intact(t, rig.beside)
}

// While the desired configuration is refused the old one keeps running, and it
// is the one whose files matter.
func TestARefusedConfigurationStillLooksAfterTheRunningOne(t *testing.T) {
	rig := newAssetRig(t)
	runtime := rig.runtime(t)
	if err := runtime.Converge(t.Context()); err != nil {
		t.Fatal(err)
	}
	rig.compiler.err = errors.New("refused")
	saveRuntimeBodyAt(t, rig.store, protocol.StreamConfig, protocol.ConfigBody{
		Core: protocol.CoreSelection{Engine: "xray", Version: "26.7.28"},
	}, 2)
	for _, path := range []string{rig.stored, rig.beside} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// A new runtime too, as after an agent restart: no idle record.
	for _, round := range []*Runtime{runtime, rig.runtime(t)} {
		if err := round.Converge(t.Context()); err == nil {
			t.Fatal("the refused configuration was accepted")
		}
		rig.intact(t, rig.stored, rig.beside)
		if err := os.Remove(rig.stored); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(rig.stored, []byte("tampered"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A second loss is a new event for the panel, and each file is told apart.
func TestAFailureThatReturnsIsReportedAgain(t *testing.T) {
	rig := newAssetRig(t)
	runtime := rig.runtime(t)
	block := func() {
		t.Helper()
		if err := os.RemoveAll(rig.beside); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(rig.beside, "in-the-way"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	converge := func() {
		t.Helper()
		if err := runtime.Converge(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	block()
	converge()
	converge()
	if err := os.RemoveAll(rig.beside); err != nil {
		t.Fatal(err)
	}
	converge()
	block()
	converge()
	keys := map[string]bool{}
	for _, issue := range rig.issues {
		keys[issue.DedupeKey] = true
	}
	if len(keys) != 2 {
		t.Fatalf("distinct reports = %d in %+v", len(keys), rig.issues)
	}
}

// The panel tells issues apart by their detail, so a standing failure must read
// the same from one try, and one agent run, to the next.
func TestTheDetailOfAStandingFailureDoesNotChange(t *testing.T) {
	rig := newAssetRig(t)
	if err := os.MkdirAll(filepath.Join(rig.beside, "in-the-way"), 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := rig.runtime(t).Converge(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if len(rig.issues) != 2 || rig.issues[0].Detail != rig.issues[1].Detail || !strings.Contains(rig.issues[0].Detail, rig.beside) {
		t.Fatalf("issues = %+v", rig.issues)
	}
}

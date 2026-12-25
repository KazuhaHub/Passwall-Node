package process

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
)

// sourceArtifact is a configuration that names one source set and carries it.
func sourceArtifact(label, ranges string) agentcore.Artifact {
	asset := agentcore.NewSourceAsset([]byte(ranges))
	artifact := testArtifact(fmt.Sprintf(`{"label":%q,"sourceIP":["ext:%s:S0"]}`, label, asset.Name))
	artifact.Assets = []agentcore.Asset{asset}
	return artifact
}

func assetPath(s *Supervisor, artifact agentcore.Artifact) string {
	return filepath.Join(s.options.StateDir, assetDirectoryName, artifact.Assets[0].Name)
}

func waitState(t *testing.T, s *Supervisor, want agentcore.ProcessState) agentcore.Status {
	t.Helper()
	deadline := time.Now().Add(testProcessTimeout)
	for time.Now().Before(deadline) {
		if status := s.Status(); status.State == want {
			return status
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state = %#v, want %s", s.Status(), want)
	return agentcore.Status{}
}

func deploymentLeftovers(t *testing.T, s *Supervisor) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(s.options.StateDir, assetCheckPattern))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestSupervisorWritesSourceSetsBeforeTheCoreReadsThem(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	artifact := sourceArtifact("a", "ranges-a")
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(assetPath(supervisor, artifact))
	if err != nil {
		t.Fatal(err)
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode())
	}
	if left := deploymentLeftovers(t, supervisor); len(left) != 0 {
		t.Fatalf("check directories left: %v", left)
	}
}

// A configuration that names no file is run with the environment it always had.
func TestSupervisorLeavesTheEnvironmentAloneWithoutSourceSets(t *testing.T) {
	t.Setenv("XRAY_LOCATION_ASSET", "/operator")
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	if err := supervisor.Apply(t.Context(), testArtifact("operator-assets")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(supervisor.options.StateDir, assetDirectoryName)); !os.IsNotExist(err) {
		t.Fatalf("an asset directory was made: %v", err)
	}
}

func TestSupervisorValidateKeepsSourceSetsOutOfTheStateDirectory(t *testing.T) {
	supervisor := newTestSupervisor(t)
	if err := supervisor.Validate(t.Context(), agentcore.Deployment{
		Artifact: sourceArtifact("a", "ranges-a"), Engine: "test", BinaryPath: supervisor.options.Binary, Version: "test",
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(supervisor.options.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("validation left %v", entries)
	}
}

// Without the file there is no rule, so there is no core either: nothing is
// started and what runs is left running.
func TestSupervisorRefusesAConfigWhoseSourceSetNobodyHas(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	good := testArtifact("good")
	if err := supervisor.Apply(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	artifact := sourceArtifact("a", "ranges-a")
	artifact.Assets = nil
	err := supervisor.Apply(t.Context(), artifact)
	if err == nil || errors.Is(err, ErrCandidateRejected) {
		t.Fatalf("apply error = %v, want a failure that does not blame the configuration", err)
	}
	if status := supervisor.Status(); status.State != agentcore.ProcessRunning || status.ConfigDigest != good.Digest {
		t.Fatalf("status = %#v", status)
	}
}

func TestSupervisorRollbackFindsThePreviousSourceSet(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	good := sourceArtifact("good", "ranges-a")
	if err := supervisor.Apply(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Apply(t.Context(), sourceArtifact("crash", "ranges-b")); err == nil {
		t.Fatal("a crashing candidate was accepted")
	}
	if status := waitState(t, supervisor, agentcore.ProcessDegraded); status.ConfigDigest != good.Digest {
		t.Fatalf("status = %#v", status)
	}
	assertCurrentConfig(t, supervisor.options.StateDir, good.Config)
	if err := agentcore.CheckAssets(filepath.Join(supervisor.options.StateDir, assetDirectoryName), []string{good.Assets[0].Name}); err != nil {
		t.Fatal(err)
	}
	// The rolled-back core is up: had it not found its file it would not be.
	if _, running := supervisor.ProcessHandle(); !running {
		t.Fatal("the previous core was not restarted")
	}
}

// restarted is a supervisor that finds artifact already confirmed on disk, as
// after a node restart, with the source set as prepare leaves it.
func restarted(t *testing.T, artifact agentcore.Artifact, prepare func(path string)) (*Supervisor, context.CancelFunc, <-chan error) {
	t.Helper()
	supervisor := newTestSupervisorWithOptions(t, func(options *Options) {
		options.RequireInitialConfigDigest = true
		options.InitialConfigDigest = artifact.Digest
	})
	dir := filepath.Join(supervisor.options.StateDir, assetDirectoryName)
	if err := agentcore.WriteAssets(dir, artifact.Assets); err != nil {
		t.Fatal(err)
	}
	prepare(assetPath(supervisor, artifact))
	if err := os.WriteFile(filepath.Join(supervisor.options.StateDir, currentConfigName), artifact.Config, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	return supervisor, cancel, done
}

func TestSupervisorRestartsAStoredConfigWithItsSourceSet(t *testing.T) {
	artifact := sourceArtifact("stored", "ranges-a")
	supervisor, cancel, done := restarted(t, artifact, func(string) {})
	defer shutdownSupervisor(t, cancel, done)
	waitState(t, supervisor, agentcore.ProcessRunning)
}

// A lost or damaged file keeps the core down; the next converge carries the
// data again and restores it. The core never runs without the rule.
func TestSupervisorStaysDownWithoutItsSourceSetUntilItIsDeployedAgain(t *testing.T) {
	for name, damage := range map[string]func(string){
		"missing":   func(path string) { _ = os.Remove(path) },
		"corrupted": func(path string) { _ = os.WriteFile(path, []byte("tampered"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			artifact := sourceArtifact("stored", "ranges-a")
			// No intact copy beside the core to take it from either.
			supervisor, cancel, done := restarted(t, artifact, func(path string) {
				damage(path)
				_ = os.Remove(filepath.Join(filepath.Dir(os.Args[0]), artifact.Assets[0].Name))
			})
			defer shutdownSupervisor(t, cancel, done)
			status := waitState(t, supervisor, agentcore.ProcessDegraded)
			if _, running := supervisor.ProcessHandle(); running || !strings.Contains(status.LastError, "source set file") {
				t.Fatalf("status = %#v", status)
			}
			if err := supervisor.Apply(t.Context(), artifact); err != nil {
				t.Fatal(err)
			}
			waitState(t, supervisor, agentcore.ProcessRunning)
			if err := agentcore.CheckAssets(filepath.Dir(assetPath(supervisor, artifact)), []string{artifact.Assets[0].Name}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Re-deploying what is already running repairs a file lost underneath it, so
// the next restart of that core has it.
func TestRedeployingTheRunningConfigRestoresItsSourceSet(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	artifact := sourceArtifact("a", "ranges-a")
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(assetPath(supervisor, artifact)); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(assetPath(supervisor, artifact)); err != nil {
		t.Fatal(err)
	}
}

// After a switch only the running and the previous configuration can still be
// started, so only their files are kept.
func TestSupervisorPrunesSourceSetsNoStoredConfigNames(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	first, second, third := sourceArtifact("1", "ranges-1"), sourceArtifact("2", "ranges-2"), sourceArtifact("3", "ranges-3")
	for _, artifact := range []agentcore.Artifact{first, second, third} {
		if err := supervisor.Apply(t.Context(), artifact); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(assetPath(supervisor, first)); !os.IsNotExist(err) {
		t.Fatalf("the oldest file is still there: %v", err)
	}
	for _, artifact := range []agentcore.Artifact{second, third} {
		if _, err := os.Stat(assetPath(supervisor, artifact)); err != nil {
			t.Fatal(err)
		}
	}
}

// A release from before source sets starts the stored configuration without
// XRAY_LOCATION_ASSET, so Xray looks beside its executable. Without a copy
// there, rolling the agent back would leave it unable to start at all.
func TestSupervisorKeepsACopyBesideTheCoreForAnOlderRelease(t *testing.T) {
	supervisor, cancel, done := startTestSupervisor(t)
	defer shutdownSupervisor(t, cancel, done)
	artifact := sourceArtifact("a", "ranges-beside")
	beside := filepath.Dir(supervisor.options.Binary)
	t.Cleanup(func() { _ = os.Remove(filepath.Join(beside, artifact.Assets[0].Name)) })
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatal(err)
	}
	if err := agentcore.CheckAssets(beside, []string{artifact.Assets[0].Name}); err != nil {
		t.Fatal(err)
	}
}

// A copy serves an older release starting the confirmed configuration, so it is
// only needed beside the running core.
func TestSupervisorRemovesCopiesFromOtherCoreDirectories(t *testing.T) {
	other := t.TempDir()
	left := agentcore.NewSourceAsset([]byte("left behind"))
	if err := agentcore.WriteAssets(other, []agentcore.Asset{left}); err != nil {
		t.Fatal(err)
	}
	supervisor := newTestSupervisorWithOptions(t, func(options *Options) {
		options.CopyDirectories = func() []string { return []string{other} }
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- supervisor.Run(ctx) }()
	defer shutdownSupervisor(t, cancel, done)
	// A switch to a configuration with no source set at all, as to sing-box.
	if err := supervisor.Apply(t.Context(), testArtifact("plain")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(other, left.Name)); !os.IsNotExist(err) {
		t.Fatalf("the copy is still there: %v", err)
	}
}

// After an agent restart the configuration is read back from disk, without the
// data of its files. It is taken from whichever copy is intact.
func TestSupervisorRestoresFilesOfAConfigurationReadFromDisk(t *testing.T) {
	stateDir := t.TempDir()
	asset := agentcore.NewSourceAsset([]byte("ranges"))
	artifact := testArtifact(`{"sourceIP":["ext:` + asset.Name + `:S0"]}`)
	artifact.Assets = []agentcore.Asset{asset}
	start := func() (*Supervisor, func()) {
		supervisor := newTestSupervisorWithOptions(t, func(options *Options) { options.StateDir = stateDir })
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- supervisor.Run(ctx) }()
		return supervisor, func() { shutdownSupervisor(t, cancel, done) }
	}
	supervisor, stop := start()
	if err := supervisor.Apply(t.Context(), artifact); err != nil {
		t.Fatal(err)
	}
	stop()
	supervisor, stop = start()
	defer stop()
	for deadline := time.Now().Add(5 * time.Second); supervisor.Status().State != agentcore.ProcessRunning; {
		if time.Now().After(deadline) {
			t.Fatalf("not running: %#v", supervisor.Status())
		}
		time.Sleep(10 * time.Millisecond)
	}
	path := filepath.Join(AssetDirectory(stateDir), asset.Name)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := supervisor.EnsureAssets(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := agentcore.CheckAssets(AssetDirectory(stateDir), []string{asset.Name}); err != nil {
		t.Fatal(err)
	}
}

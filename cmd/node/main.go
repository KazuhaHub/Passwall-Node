// Command node is the production Passwall-Node daemon.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/KazuhaHub/passwall-node/v4/corecatalog"
	"github.com/KazuhaHub/passwall-node/v4/internal/agent"
	agentcore "github.com/KazuhaHub/passwall-node/v4/internal/core"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/install"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/process"
	coreruntime "github.com/KazuhaHub/passwall-node/v4/internal/core/runtime"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/singbox"
	"github.com/KazuhaHub/passwall-node/v4/internal/core/xray"
	"github.com/KazuhaHub/passwall-node/v4/internal/diagnostics"
	"github.com/KazuhaHub/passwall-node/v4/internal/host"
	"github.com/KazuhaHub/passwall-node/v4/internal/lifecycle"
	"github.com/KazuhaHub/passwall-node/v4/internal/manage"
	"github.com/KazuhaHub/passwall-node/v4/internal/nodeconfig"
	"github.com/KazuhaHub/passwall-node/v4/internal/nodeevent"
	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	statesqlite "github.com/KazuhaHub/passwall-node/v4/internal/state/sqlite"
	"github.com/KazuhaHub/passwall-node/v4/internal/upgrade"
	buildversion "github.com/KazuhaHub/passwall-node/v4/internal/version"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

const defaultXrayAPIListen = "127.0.0.1:10085"
const defaultSingBoxAPIListen = "127.0.0.1:10086"

type options struct {
	Endpoint          string
	AgentID           string
	CredentialFile    string
	DataDir           string
	XrayAPIListen     string
	SingBoxAPIListen  string
	AllowInsecureHTTP bool
	ShowVersion       bool
}

// nodeLogger keeps the line-oriented shape operators already see from Xray and
// from passwall-sub-panel, instead of slog's key=value timestamp and level:
//
//	2026/09/17 08:15:36.091882 [Info] passwall-node: message
//
// A managed core writes into the same journal, so a second log dialect on the
// agent's own lines is what makes an incident hard to read. The writer sits
// behind a mutex because the lifecycle services report failures concurrently
// during shutdown and recovery.
type nodeLogger struct {
	mu  sync.Mutex
	out io.Writer
	now func() time.Time
}

func newNodeLogger(out io.Writer) *nodeLogger {
	return &nodeLogger{out: out, now: time.Now}
}

func (l *nodeLogger) printf(level, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	message := fmt.Sprintf(format, args...)
	message = strings.NewReplacer("\r\n", `\n`, "\n", `\n`, "\r", `\r`).Replace(message)
	_, _ = fmt.Fprintf(l.out, "%s [%s] passwall-node: %s\n",
		l.now().UTC().Format("2006/01/02 15:04:05.000000"), level, message)
}

func (l *nodeLogger) Infof(format string, args ...any)  { l.printf("Info", format, args...) }
func (l *nodeLogger) Warnf(format string, args ...any)  { l.printf("Warning", format, args...) }
func (l *nodeLogger) Errorf(format string, args ...any) { l.printf("Error", format, args...) }

func main() {
	if filepath.Base(os.Args[0]) == "pn" {
		if err := manage.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "pn:", err)
			os.Exit(1)
		}
		return
	}
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		newNodeLogger(os.Stderr).Errorf("%v", err)
		// Most failures exit 1. The doctor distinguishes "a check failed" from
		// "the doctor could not run" with 2, and a caller scripting it has to be
		// able to tell those apart.
		os.Exit(exitCodeFor(err))
	}
}

func run(arguments []string, stdout, stderr io.Writer) error {
	// Subcommands are recognised BEFORE the daemon's flag parsing, so a daemon
	// flag can never be silently applied to a command that must not start
	// anything. Each one owns its own FlagSet.
	if len(arguments) > 0 && arguments[0] == "doctor" {
		return runDoctor(arguments[1:], stdout, stderr)
	}
	if len(arguments) == 1 {
		switch arguments[0] {
		case "--upgrade-info":
			return json.NewEncoder(stdout).Encode(upgrade.BuildInfo{Version: buildversion.Version, StateSchema: statesqlite.SupportedSchema, UpgradeContract: upgrade.UpgradeContract})
		case "--run-upgrade-helper":
			ctx, stop := signalContext(context.Background())
			defer stop()
			return upgrade.RunHelper(ctx, upgrade.InstallRoot, statesqlite.SupportedSchema)
		case "--run-docker-upgrade-helper":
			ctx, stop := signalContext(context.Background())
			defer stop()
			return upgrade.RunDockerHelper(ctx, buildversion.Version, statesqlite.SupportedSchema, stderr)
		case "--enable-remote-upgrade":
			return enableRemoteUpgrade()
		}
	}
	parsed, err := parseOptions(arguments, stderr)
	if err != nil {
		return err
	}
	if parsed.ShowVersion {
		_, err := fmt.Fprintln(stdout, buildversion.String())
		return err
	}
	if err := validateOptions(parsed); err != nil {
		return err
	}
	credential, err := readCredential(parsed.CredentialFile)
	if err != nil {
		return err
	}
	signer, err := agent.NewBearerSigner(credential)
	if err != nil {
		return fmt.Errorf("credential file: %w", err)
	}

	ctx, stop := signalContext(context.Background())
	defer stop()
	logger := newNodeLogger(stderr)
	if err := os.MkdirAll(parsed.DataDir, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	singBoxAPISecret, err := loadOrCreateSecret(filepath.Join(parsed.DataDir, "secrets", "sing-box-api"))
	if err != nil {
		return err
	}
	store, err := statesqlite.Open(ctx, filepath.Join(parsed.DataDir, "state.db"))
	if err != nil {
		return err
	}
	defer store.Close()

	// The node's own recent events, recorded from the three places that already
	// notice something worth reporting: the sync loop, the core supervisor and
	// the task worker. It is created here because those are built below, and the
	// diagnostic that reads it is only one of its consumers.
	eventRing := diagnostics.NewRing(diagnostics.DefaultRingCapacity,
		func() int64 { return time.Now().UnixMilli() })

	coreRoot := filepath.Join(parsed.DataDir, "cores")
	installer, err := install.New(install.Options{RootDir: coreRoot})
	if err != nil {
		return err
	}
	installer.SweepLeftovers()
	// Preserve the v1 on-disk location across the multi-core upgrade. The
	// directory name is legacy-only; its contents are core-neutral artifacts.
	stateDir := filepath.Join(parsed.DataDir, "runtime", "xray")
	initial, err := prepareInitialCore(ctx, store, installer, coreRoot, process.AssetDirectory(stateDir))
	if err != nil {
		return err
	}
	supervisor, err := process.NewSupervisor(process.Options{
		Engine: initial.Engine, Binary: initial.BinaryPath, Version: initial.Version,
		StateDir: stateDir,
		CopyDirectories: func() []string {
			directories, _ := filepath.Glob(install.VersionDir(coreRoot, "xray", "*"))
			return directories
		},
		Commands: coreCommand,
		Stdout:   stdout, Stderr: stderr,
		Events:                     eventRing,
		OnUnexpectedExit:           func(err error) { logger.Warnf("core exited unexpectedly: %v", err) },
		RequireInitialConfigDigest: true,
		InitialConfigDigest:        initial.ConfigDigest,
	})
	if err != nil {
		return err
	}
	// Listening comes before everything that reads its result: the compiler is
	// given the socket only if this worked, and the capability is declared only
	// if it did.
	now := time.Now
	issues := agent.OutboxIssueSink{
		Store: store, Map: agent.DefaultIssueMapper, NowMS: func() int64 { return now().UnixMilli() },
	}
	audit := startAuditReceiver(parsed.DataDir, logger.Warnf)
	runtimeOptions := coreruntime.Options{
		Store: store, Installer: installer, Supervisor: supervisor, Warnf: logger.Warnf, Issues: issues,
		CompilerFactory: compilerFactory(parsed, singBoxAPISecret, audit),
	}
	if audit != nil {
		runtimeOptions.Audit = audit.Sink
	}
	coreRuntime, err := coreruntime.New(runtimeOptions)
	if err != nil {
		return err
	}
	xrayTelemetry, err := xray.NewTelemetry(xray.TelemetryOptions{
		Store: store, Status: supervisor.Status, APIListen: parsed.XrayAPIListen,
	})
	if err != nil {
		return err
	}
	singBoxTelemetry, err := singbox.NewTelemetry(singbox.TelemetryOptions{
		Store: store, Status: supervisor.Status, APIListen: parsed.SingBoxAPIListen,
		APISecret: singBoxAPISecret, OnError: func(err error) { logger.Errorf("%v", err) },
	})
	if err != nil {
		return err
	}
	telemetry := agentcore.TelemetryRouter{
		Status: supervisor.Status,
		Adapters: map[string]agentcore.Telemetry{
			"xray": xrayTelemetry, "sing-box": singBoxTelemetry,
		},
	}
	// These are explicit operational guard margins, not execution TTLs or a
	// measured hardware/SLA guarantee. Individual kinds still need execution,
	// recovery and restore acceptance before production handlers are registered.
	taskClock, clockErr := agent.NewControlPlaneTaskClock(agent.ClockOptions{
		MaxAnchorAge: 30 * time.Second, MaxRoundTrip: 30 * time.Second,
		Uncertainty: time.Second,
	})
	var startClock state.TaskStartClock
	if clockErr != nil {
		logger.Warnf("task start clock unavailable; expiry tasks stay disabled: %v", clockErr)
	} else {
		startClock = taskClock
	}
	var upgradeClient *upgrade.Client
	// WP10's redacted remote diagnostic. Registering it here is what advertises
	// the capability, so it cannot wait for the collector below: it reaches that
	// through a closure instead.
	var hostCollector host.Collector
	handlers := map[string]agent.TaskHandler{}
	handlers[protocol.TaskKindDiagnosticsCollectV1] = newDiagnosticsHandler(
		parsed, store, supervisor, eventRing, func() host.Collector { return hostCollector }, now,
	)
	if startClock != nil {
		upgradeClient = remoteUpgradeClient(parsed, buildversion.Version, startClock, coreRuntime.Converge, logger)
	}
	if upgradeClient != nil {
		// REGISTERED HERE, ADVERTISED PER REPORT. The client exists whenever
		// this process is a supported managed installation; whether its helper is
		// ready is asked again for every report through the client's
		// TaskAvailable, so a helper that starts after the agent — or stops
		// while it runs — shows up in the next report instead of at the next
		// restart. See remoteUpgradeClient.
		handlers[upgrade.TaskKind] = upgradeClient
	}
	taskRegistry, err := agent.NewTaskRegistry(handlers)
	if err != nil {
		return err
	}
	taskWorker, err := agent.NewTaskWorker(agent.TaskWorkerOptions{
		Store: store, Registry: taskRegistry, Now: now, Clock: startClock, Events: eventRing,
	})
	if err != nil {
		return err
	}
	processor, err := agent.NewProcessor(agent.ProcessorOptions{
		Store: store, Runtime: coreRuntime, Issues: issues,
		SkewToleranceRounds: 3, ObjectIssueTimeout: 5 * time.Minute, Now: now,
		TaskWake: taskWorker.Wake, TaskClock: startClock,
	})
	if err != nil {
		return err
	}
	runtimeStats := agent.NewRuntimeStatsWithCore(now, supervisor.Status)
	syncer, err := agent.NewHTTPSyncer(parsed.Endpoint, agent.HTTPOptions{
		Signer: signer, AllowInsecureHTTP: parsed.AllowInsecureHTTP,
		UserAgent: "passwall-node/" + buildversion.String(),
		Stats:     runtimeStats,
		SyncGzip:  slices.Contains(staticCapabilities(false, false), protocol.CapabilitySyncGzip),
	})
	if err != nil {
		return err
	}
	forwardCounters := &agent.ForwardCounterCache{}
	prober, err := agent.NewProber(agent.ProberOptions{
		Deployment: store.CoreDeployment, Status: supervisor.Status, Warnf: logger.Warnf,
	})
	if err != nil {
		return err
	}
	observer := &agent.ObservationService{
		Telemetry: telemetry, Store: store, Issues: issues, Status: supervisor.Status, Now: now,
		Forwards: forwardCounters,
	}
	// A core's counters stop with it. What it counted since the last report is
	// read once more before a deployment replaces it.
	coreRuntime.SetBeforeStop(func(ctx context.Context) (bool, error) {
		observation, err := observer.Observe(ctx)
		return observation.GateChanged, err
	})
	// Capabilities fixed for the process lifetime. The task capabilities are
	// NOT among them: they come from taskWorker.Capabilities, which the report
	// builder calls for every report, because one of them — remote upgrade —
	// depends on a helper outside this process.
	var hostTelemetry bool
	// THE CAPABILITY IS DECLARED FROM THE RESULT, NOT FROM THE PLATFORM. A build
	// whose collector could not be constructed must not advertise
	// host.telemetry.v1: the panel would then expect telemetry from a node that
	// will never send any, and "old node" would stop being distinguishable from
	// "node that stopped collecting".
	var hostReporter *agent.HostReporter
	hostCollector, err = host.New(host.Options{
		DataDir: parsed.DataDir, Core: supervisor.ProcessHandle, Runtime: runtimeStats.Observation,
	})
	if err != nil {
		// A platform with no collector is a legitimate build, not a failure: the
		// diagnostic reports the same thing through collector.host, and the
		// closure above sees nil.
		hostCollector = nil
		logger.Warnf("host telemetry is unavailable on this platform: %v", err)
	} else if hostReporter, err = agent.NewHostReporter(agent.HostReporterOptions{
		Collector: hostCollector, Issues: issues, Now: now, Events: eventRing,
	}); err != nil {
		return err
	}
	hostTelemetry = hostReporter != nil
	capabilities := staticCapabilities(hostTelemetry, audit != nil)
	reports := nodeReportBuilder(parsed.AgentID, store, supervisor.Status, now, capabilities, taskWorker, coreRuntime.PolicyStatus, forwardCounters, prober.Results, coreRuntime.Engine)
	reports.InterfaceAddresses = agent.PublicInterfaceAddresses(nil)
	if audit != nil {
		// Only Xray reports refusals (see singbox.Compiler.applyGuard); on
		// sing-box the table stays empty and nothing is attached.
		reports.SourceGuardHits = audit.Sink.GuardHits
	}
	synchronizer := agent.Synchronizer{
		Reports: reports,
		Syncer:  syncer, Store: store, Processor: processor, Observer: observer,
		TaskClock: taskClock, OnTaskClockError: func(err error) { logger.Warnf("task start authorization held: %v", err) },
		LocalConverger: coreRuntime,
		Host:           hostReporter,
		Stats:          runtimeStats,
	}
	if audit != nil {
		synchronizer.Audit, err = agent.NewAuditReporter(agent.AuditReporterOptions{Source: audit.Sink, Warnf: logger.Warnf})
		if err != nil {
			return err
		}
	}
	if upgradeClient != nil {
		synchronizer.OnSynced = func(ctx context.Context) error { return upgradeClient.RecordReady(ctx, store) }
	}
	runner, err := agent.NewRunner(synchronizer, agent.RunnerOptions{OnError: func(err error) {
		logger.Warnf("sync failed; retrying: %v", err)
		// A FIXED SUMMARY, NOT err. A sync error is whatever the HTTP client
		// produced, and that can include the endpoint it was talking to —
		// section 13.3 keeps endpoints, queries and userinfo out of a
		// diagnostic. The event carries when it happened, which is what a reader
		// needs; the detail stays in the local log, where it already was.
		nodeevent.Record(eventRing, protocol.DiagnosticsEventSyncFailed,
			protocol.DiagnosticsSeverityWarning, "a sync round failed")
	}})
	if err != nil {
		return err
	}
	taskWorker.SetResultNotifier(runner.Wake)

	// Before the first report is built: an agent restarted with an unchanged
	// config redeploys nothing, so nothing else would set the policy status.
	if err := coreRuntime.RestoreStatus(ctx); err != nil {
		return fmt.Errorf("restore destination policy status: %w", err)
	}

	logger.Infof("starting agent_id=%s version=%s endpoint=%s", parsed.AgentID, buildversion.String(), parsed.Endpoint)
	services := []lifecycle.Service{
		{Name: "core supervisor", Run: supervisor.Run},
		{Name: "sing-box telemetry", Run: singBoxTelemetry.Run},
		{Name: "local expiry", Run: func(ctx context.Context) error {
			return coreRuntime.RunExpiryLoop(ctx, func(err error) { logger.Errorf("%v", err) })
		}},
		{Name: "link probes", Run: prober.Run},
		{Name: "task worker", Run: taskWorker.Run},
		{Name: "control-plane sync", Run: runner.Run},
	}
	if audit != nil {
		// A service like the supervisor, with the same failure meaning: if the
		// receiver stops, the agent exits and is restarted. Running on without
		// it would leave the node declaring audit.hits.v1 while every webhook
		// failed, and the panel would show hits being recorded that were not.
		services = append(services, lifecycle.Service{Name: "audit receiver", Run: audit.Sink.Serve})
	}
	err = lifecycle.Run(ctx, services...)
	if err == nil {
		logger.Infof("stopped")
	}
	return err
}

// nodeReportBuilder is the report builder run() gives the synchronizer. static
// is what this process decided at startup and keeps for its lifetime, such as
// host telemetry; the task capabilities are NOT among them.
//
// THE WORKER'S METHOD IS PASSED, NOT ITS RESULT. worker.Capabilities is asked
// again for every report because remote upgrade is advertised only while a
// helper outside this process is ready, and that changes under a running
// agent. Passing worker.Capabilities() here would take the answer once, at
// startup — the defect this replaced, where an agent that came up before its
// updater never advertised remote upgrade until it was restarted. It is a
// function of its own so the tests build their reports through exactly this
// wiring rather than a copy of it.
func nodeReportBuilder(agentID string, store state.Store, status func() agentcore.Status, now func() time.Time, static []string, worker *agent.TaskWorker, policyStatus func() protocol.PolicyStatus, transit *agent.ForwardCounterCache, probes func() []protocol.ProbeResult, engine func() string) agent.ReportBuilder {
	var forwardCounters func() []protocol.ForwardCounters
	var linkCounters func() []protocol.LinkCounters
	if transit != nil {
		forwardCounters, linkCounters = transit.Snapshot, transit.LinkSnapshot
	}
	return agent.ReportBuilder{
		AgentID: agentID, AgentVersion: buildversion.String(),
		Store: store, CoreStatus: status, Now: now,
		Capabilities: static, CapabilitySource: engineCapabilities(worker.Capabilities, engine),
		PolicyStatus: policyStatus, ForwardCounters: forwardCounters, LinkCounters: linkCounters, Probes: probes,
	}
}

// engineCapabilities adds to every report the capabilities that only some
// engines have. transit.source_guard.v1 is declared while the selected engine is
// Xray or sing-box, which both compile the guard into routing rules (sing-box
// reports no refusals; see the README); like the one below it follows the
// engine and is unknown before the first convergence. transit.sni.v1 is declared while the selected engine is Xray:
// the panel must send Transit.Fronts only to a node that declared it, and a
// node that switched to sing-box (which cannot front) must stop declaring it,
// which the next report reflects because this is asked for every report.
// Before the first convergence the engine is unknown and nothing is declared.
func engineCapabilities(base func() []string, engine func() string) func() []string {
	return func() []string {
		capabilities := base()
		if engine == nil {
			return capabilities
		}
		switch engine() {
		case "xray":
			capabilities = append(capabilities, protocol.CapabilityTransitSNI, protocol.CapabilitySourceGuard)
		case "sing-box":
			capabilities = append(capabilities, protocol.CapabilitySourceGuard)
		}
		return capabilities
	}
}

// staticCapabilities are the capabilities fixed for the process lifetime.
//
// policy.destination.v1, policy.destination.groups.v1 and
// policy.destination.resolve.v1 are always among them and are NOT in the
// per-report CapabilitySource: both engines enforce them, and the panel can
// switch engine under a running agent, so a declaration that followed the
// engine would flicker and make the panel withdraw and resend the policy. The
// resolve one is declared only because BOTH engines compile on_demand: it means
// "on every engine this agent runs", which is why the sing-box compiler could
// not be left out of the release.
//
// policy.source.countries.v1 is among them for the same reasons: both compilers
// take a source rule's countries and its negation (Xray through a data file it
// is given, sing-box through an inline rule set), so it too means "on every
// engine this agent runs".
//
// transit.forward.v1 and transit.link.v1 are always among them: both engines
// relay forwards and run links, and both measure them: Xray from its
// statistics, sing-box from its connection ledger (a relayed connection is
// counted under its transit key, never as a user's usage). A node that relays
// nothing sends no transit counters, which the panel reads as "not measured".
// Users are charged on their listener on both engines either way.
//
// transit.probe.v1 is always among them: the self-test goes through whichever
// core runs, the end-to-end probe by a loopback inbound both compilers emit,
// and a node with no Transit.Probe simply reports no probes.
// transit.route.v1 is always among them: both compilers build the per-exit
// segments of a routed listener (and honour DestinationRule.Exits), so a node
// that declares transit.link.v1 can take routes on either engine.
// transit.sni.v1 is NOT among them: only Xray compiles fronts, and the protocol
// says an engine that cannot front must not declare it. It is declared per
// report, from the engine the desired config selects (see
// engineCapabilities), so a switch to sing-box withdraws it on the next report.
// sync.gzip.v1 is always among them: the HTTP syncer implements the whole
// negotiation (its first report is plain; it compresses only after the panel
// advertises Accept-Encoding: gzip).
//
// audit.hits.v1 and audit.usage.v1 are among them only when the audit receiver
// is listening, which is decided once at startup; a receiver that fails
// afterwards takes the agent down rather than leaving the declaration untrue.
// They are declared together and statically, for both engines: the receiver
// serves both paths, and the panel works out from the engine whether usage is
// actually collected (only Xray has a webhook, so a sing-box node enforces but
// records nothing). audit.hits.egress.v1 goes with them: the receiver reads a
// hit's egress off the outbound tag, and which hits carry it is up to the
// policy (audit_egress), which PSP sets only for an Xray entry with egress.
func staticCapabilities(hostTelemetry, auditHits bool) []string {
	capabilities := []string{protocol.CapabilityDestinationPolicy, protocol.CapabilityDestinationGroups, protocol.CapabilityDestinationResolve, protocol.CapabilitySourceCountries, protocol.CapabilityTransitForward, protocol.CapabilityTransitLink, protocol.CapabilityTransitProbe, protocol.CapabilityTransitRoute, protocol.CapabilitySyncGzip}
	if hostTelemetry {
		// The Linux collector always installs the link address lookup, and a
		// failed lookup is reported per sample with network.addresses, so the
		// two are declared together.
		capabilities = append(capabilities, protocol.CapabilityHostTelemetry, protocol.CapabilityHostInterfaceAddresses)
	}
	if auditHits {
		capabilities = append(capabilities, protocol.CapabilityAuditHits, protocol.CapabilityAuditHitsEgress, protocol.CapabilityAuditUsage)
	}
	return capabilities
}

func parseOptions(arguments []string, stderr io.Writer) (options, error) {
	var parsed options
	flags := flag.NewFlagSet("passwall-node", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&parsed.Endpoint, "endpoint", "", "absolute PSP /v1/node/sync URL")
	flags.StringVar(&parsed.AgentID, "agent-id", "", "registered PSP node agent ID")
	flags.StringVar(&parsed.CredentialFile, "credential-file", "", "absolute path to the private node credential")
	flags.StringVar(&parsed.DataDir, "data-dir", "", "absolute private state directory")
	flags.StringVar(&parsed.XrayAPIListen, "xray-api-listen", defaultXrayAPIListen, "loopback Xray statistics endpoint")
	flags.StringVar(&parsed.SingBoxAPIListen, "sing-box-api-listen", defaultSingBoxAPIListen, "loopback sing-box telemetry endpoint")
	flags.BoolVar(&parsed.AllowInsecureHTTP, "allow-insecure-http", false, "allow plain HTTP (development only)")
	flags.BoolVar(&parsed.ShowVersion, "version", false, "print build version and exit")
	if err := flags.Parse(arguments); err != nil {
		return options{}, err
	}
	if flags.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	return parsed, nil
}

func validateOptions(options options) error {
	if options.Endpoint == "" || options.AgentID == "" || options.CredentialFile == "" || options.DataDir == "" {
		return errors.New("endpoint, agent-id, credential-file and data-dir are required")
	}
	if !filepath.IsAbs(options.CredentialFile) || !filepath.IsAbs(options.DataDir) {
		return errors.New("credential-file and data-dir must be absolute paths")
	}
	if !nodeconfig.ValidAgentID(options.AgentID) {
		return errors.New("agent-id must be 1..64 canonical ASCII characters")
	}
	if strings.TrimSpace(options.Endpoint) != options.Endpoint || strings.TrimSpace(options.XrayAPIListen) != options.XrayAPIListen ||
		strings.TrimSpace(options.SingBoxAPIListen) != options.SingBoxAPIListen {
		return errors.New("endpoint and core API listen addresses must be canonical")
	}
	return nil
}

func readCredential(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect credential file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("credential file must be a regular file, not a symlink")
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("credential file must not be accessible by group or others")
	}
	if info.Size() > protocol.MaxNodeCredentialBytes+2 {
		return "", errors.New("credential file is too large")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read credential file: %w", err)
	}
	contents = bytes.TrimSuffix(contents, []byte("\r\n"))
	contents = bytes.TrimSuffix(contents, []byte("\n"))
	return string(contents), nil
}

func loadOrCreateSecret(secretPath string) (string, error) {
	if !filepath.IsAbs(secretPath) {
		return "", errors.New("secret path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(secretPath), 0o700); err != nil {
		return "", fmt.Errorf("create secrets directory: %w", err)
	}
	if secret, err := readPrivateSecret(secretPath); err == nil {
		return secret, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate local API secret: %w", err)
	}
	secret := hex.EncodeToString(random)
	file, err := os.OpenFile(secretPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return readPrivateSecret(secretPath)
	}
	if err != nil {
		return "", fmt.Errorf("create local API secret: %w", err)
	}
	if _, err := file.WriteString(secret + "\n"); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("write local API secret: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return "", fmt.Errorf("sync local API secret: %w", err)
	}
	if err := file.Close(); err != nil {
		return "", fmt.Errorf("close local API secret: %w", err)
	}
	return secret, nil
}

func readPrivateSecret(secretPath string) (string, error) {
	info, err := os.Lstat(secretPath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("local API secret must be a regular file, not a symlink")
	}
	if goruntime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("local API secret must not be accessible by group or others")
	}
	if info.Size() > 256 {
		return "", errors.New("local API secret is too large")
	}
	content, err := os.ReadFile(secretPath)
	if err != nil {
		return "", fmt.Errorf("read local API secret: %w", err)
	}
	secret := strings.TrimSpace(string(content))
	if len(secret) < 32 || strings.ContainsAny(secret, " \t\r\n") {
		return "", errors.New("local API secret is invalid")
	}
	return secret, nil
}

type initialCore struct {
	Engine       string
	Version      string
	BinaryPath   string
	ConfigDigest string
}

func prepareInitialCore(ctx context.Context, store state.Store, installer *install.Installer, root, assetDirectory string) (initialCore, error) {
	deployment, err := store.CoreDeployment(ctx)
	if errors.Is(err, state.ErrNotFound) {
		release, resolveErr := corecatalog.Recommended("xray")
		if resolveErr != nil {
			return initialCore{}, resolveErr
		}
		asset, assetErr := installer.AssetFor(release)
		if assetErr != nil {
			return initialCore{}, assetErr
		}
		return initialCore{
			Engine:     release.Engine,
			Version:    release.Version,
			BinaryPath: filepath.Join(root, release.Engine, "versions", release.Version, asset.Binary),
		}, nil
	}
	if err != nil {
		return initialCore{}, fmt.Errorf("read last confirmed core deployment: %w", err)
	}
	release, err := corecatalog.Resolve(deployment.Engine, deployment.Version)
	if err != nil {
		return initialCore{}, fmt.Errorf("resolve last confirmed core deployment: %w", err)
	}
	config, assets := storedConfiguration(deployment.Artifact, assetDirectory)
	installed, err := installer.Install(ctx, install.Request{
		Engine: deployment.Engine, Version: deployment.Version,
		AcceptRestricted:     release.RequiresConfirmation,
		CurrentConfiguration: config, Assets: assets,
	})
	if err != nil {
		return initialCore{}, fmt.Errorf("verify last confirmed core installation: %w", err)
	}
	return initialCore{
		Engine: installed.Engine, Version: installed.Version,
		BinaryPath: installed.BinaryPath, ConfigDigest: deployment.ConfigDigest,
	}, nil
}

// storedConfiguration is what the last confirmed configuration can be checked
// with at start: itself and its files, or nothing when a file is gone or
// damaged.
func storedConfiguration(config []byte, assetDirectory string) ([]byte, []agentcore.Asset) {
	names := agentcore.ReferencedAssets(config)
	if len(names) == 0 {
		return config, nil
	}
	assets, err := agentcore.LoadAssets(assetDirectory, names)
	if err != nil {
		return nil, nil
	}
	return config, assets
}

func coreCommand(engine string) (process.Command, error) {
	switch engine {
	case "xray":
		return process.Command{
			RunArgs:      func(configPath string) []string { return []string{"run", "-config", configPath} },
			ValidateArgs: func(configPath string) []string { return []string{"run", "-test", "-config", configPath} },
		}, nil
	case "sing-box":
		return process.Command{
			RunArgs:      func(configPath string) []string { return []string{"run", "-c", configPath} },
			ValidateArgs: func(configPath string) []string { return []string{"check", "-c", configPath} },
		}, nil
	default:
		return process.Command{}, fmt.Errorf("core engine %q is unsupported", engine)
	}
}

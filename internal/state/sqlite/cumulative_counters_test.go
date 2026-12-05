package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// A core restart starts the core's own counters from zero under a new process
// epoch. What the node reports must keep growing, under the epoch it was first
// reported with: the panel reads a new epoch as a reset and books nothing for
// the interval around it.
func TestCountersAccumulateAcrossCoreProcesses(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	clientKey := protocol.NewClientKey(1)
	listenerKey := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, clientKey, listenerKey)

	apply := func(epoch uint64, up, down int64) error {
		t.Helper()
		_, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
			Clients:   []state.CounterUpdate{{Key: clientKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
			Listeners: []state.ListenerCounterUpdate{{Key: listenerKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
		}, 10)
		return err
	}
	want := func(step string, up, down int64) {
		t.Helper()
		client, err := store.Client(ctx, clientKey)
		if err != nil {
			t.Fatal(err)
		}
		listener, err := store.Listener(ctx, listenerKey)
		if err != nil {
			t.Fatal(err)
		}
		if client.UpBytes != up || client.DownBytes != down || client.CounterEpoch != 5 {
			t.Fatalf("%s: client = %d/%d epoch %d, want %d/%d epoch 5", step, client.UpBytes, client.DownBytes, client.CounterEpoch, up, down)
		}
		if listener.UpBytes != up || listener.DownBytes != down || listener.CounterEpoch != 5 {
			t.Fatalf("%s: listener = %d/%d epoch %d, want %d/%d epoch 5", step, listener.UpBytes, listener.DownBytes, listener.CounterEpoch, up, down)
		}
	}

	if err := apply(5, 100, 200); err != nil {
		t.Fatal(err)
	}
	want("first sample", 100, 200)
	if err := apply(5, 150, 260); err != nil {
		t.Fatal(err)
	}
	want("same process", 150, 260)
	// The restarted core counts from zero again.
	if err := apply(6, 10, 20); err != nil {
		t.Fatal(err)
	}
	want("after restart", 160, 280)
	if err := apply(6, 30, 50); err != nil {
		t.Fatal(err)
	}
	want("restarted process grows", 180, 310)

	if err := apply(6, 29, 50); !errors.Is(err, state.ErrCounterRollback) {
		t.Fatalf("lower sample of the same process: error = %v, want ErrCounterRollback", err)
	}
	if err := apply(5, 500, 500); !errors.Is(err, state.ErrCounterRollback) {
		t.Fatalf("sample of an earlier process: error = %v, want ErrCounterRollback", err)
	}
	want("after rejected samples", 180, 310)
}

// The last sample taken from a core before it is stopped is that process's
// final word. The first sample of its successor, which is zero or close to it,
// must add to it and never replace it.
func TestFinalSampleOfAStoppedProcessIsNotOverwritten(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	key := protocol.NewClientKey(1)
	ensureCounterRows(t, store, key, protocol.NewListenerKey(2))
	for _, step := range []struct {
		epoch            uint64
		up, down         int64
		wantUp, wantDown int64
	}{
		{epoch: 3, up: 100, down: 100, wantUp: 100, wantDown: 100},
		{epoch: 3, up: 140, down: 170, wantUp: 140, wantDown: 170}, // collected just before the stop
		{epoch: 4, up: 0, down: 0, wantUp: 140, wantDown: 170},
		{epoch: 4, up: 7, down: 9, wantUp: 147, wantDown: 179},
	} {
		if err := store.UpdateCounters(ctx, state.CounterUpdate{
			Key: key, Present: true, UpBytes: step.up, DownBytes: step.down, CounterEpoch: step.epoch,
		}, 10); err != nil {
			t.Fatal(err)
		}
		client, err := store.Client(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		if client.UpBytes != step.wantUp || client.DownBytes != step.wantDown || client.CounterEpoch != 3 {
			t.Fatalf("after sample %+v: client = %d/%d epoch %d", step, client.UpBytes, client.DownBytes, client.CounterEpoch)
		}
	}
}

// A database written before counters were cumulative holds the running
// process's raw sample and no ledger. Upgrading must report the same figure
// under the same epoch, and keep counting from it.
func TestCountersWrittenByAnOlderBinaryContinueWithoutAJump(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "agent.db")
	old := openTestStore(t, path)
	if _, err := old.db.ExecContext(ctx, `DROP TABLE counter_ledger`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.ExecContext(ctx, `INSERT INTO client_runtime
		(client_key, subject_key, present, up_bytes, down_bytes, counter_epoch, updated_at_ms)
		VALUES ('cli_7', 'usr_3', 1, 500, 700, ?, 1)`, encodeUint64(7)); err != nil {
		t.Fatal(err)
	}
	if _, err := old.db.ExecContext(ctx, `INSERT INTO listener_runtime
		(listener_key, present, up_bytes, down_bytes, counter_epoch, updated_at_ms)
		VALUES ('lst_2', 1, 900, 1100, ?, 1)`, encodeUint64(7)); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	store := openTestStore(t, path)
	clientKey, listenerKey := protocol.NewClientKey(7), protocol.NewListenerKey(2)
	client, err := store.Client(ctx, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := store.Listener(ctx, listenerKey)
	if err != nil {
		t.Fatal(err)
	}
	if client.UpBytes != 500 || client.DownBytes != 700 || client.CounterEpoch != 7 ||
		listener.UpBytes != 900 || listener.DownBytes != 1100 || listener.CounterEpoch != 7 {
		t.Fatalf("migrated counters jumped: client=%+v listener=%+v", client, listener)
	}
	// The process that wrote the old row is still the one being sampled.
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients:   []state.CounterUpdate{{Key: clientKey, Present: true, UpBytes: 510, DownBytes: 700, CounterEpoch: 7}},
		Listeners: []state.ListenerCounterUpdate{{Key: listenerKey, Present: true, UpBytes: 900, DownBytes: 1105, CounterEpoch: 7}},
	}, 2); err != nil {
		t.Fatal(err)
	}
	// And its successor adds to what it left.
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients:   []state.CounterUpdate{{Key: clientKey, Present: true, UpBytes: 5, DownBytes: 5, CounterEpoch: 8}},
		Listeners: []state.ListenerCounterUpdate{{Key: listenerKey, Present: true, UpBytes: 1, DownBytes: 1, CounterEpoch: 8}},
	}, 3); err != nil {
		t.Fatal(err)
	}
	client, _ = store.Client(ctx, clientKey)
	listener, _ = store.Listener(ctx, listenerKey)
	if client.UpBytes != 515 || client.DownBytes != 705 || client.CounterEpoch != 7 ||
		listener.UpBytes != 901 || listener.DownBytes != 1106 || listener.CounterEpoch != 7 {
		t.Fatalf("counters after the upgrade: client=%+v listener=%+v", client, listener)
	}
}

// Remote upgrade can roll back to the previous binary on the same database,
// and forward again. That binary overwrites the counters with its raw sample
// under a newer epoch and leaves the ledger as it was. The stale ledger entry
// must not be measured against: the row is that binary's sample now.
func TestCountersContinueAfterAnOlderBinaryRanInBetween(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	key := protocol.NewClientKey(1)
	listenerKey := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, key, listenerKey)
	apply := func(epoch uint64, up, down int64) {
		t.Helper()
		if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
			Clients:   []state.CounterUpdate{{Key: key, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
			Listeners: []state.ListenerCounterUpdate{{Key: listenerKey, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch}},
		}, 10); err != nil {
			t.Fatal(err)
		}
	}
	apply(5, 100, 200)
	apply(6, 60, 80)
	assertCounters(t, store, key, listenerKey, 160, 280, 5)

	// The older binary samples its own core process, epoch 9.
	for _, statement := range []string{
		`UPDATE client_runtime SET up_bytes = 3, down_bytes = 4, counter_epoch = ?`,
		`UPDATE listener_runtime SET up_bytes = 3, down_bytes = 4, counter_epoch = ?`,
	} {
		if _, err := store.db.ExecContext(ctx, statement, encodeUint64(9)); err != nil {
			t.Fatal(err)
		}
	}
	assertCounters(t, store, key, listenerKey, 3, 4, 9)
	// Forward again while that core process still runs, then a restart.
	apply(9, 5, 6)
	assertCounters(t, store, key, listenerKey, 5, 6, 9)
	apply(10, 1, 1)
	assertCounters(t, store, key, listenerKey, 6, 7, 9)
}

// The quota gate compares the reported counter with a baseline the panel took
// from it. A restart used to drop the counter below that baseline, which read
// as an unconfigured gate and cut every metered client off until the panel
// sent a new baseline.
func TestQuotaGateBaselineSurvivesACoreRestart(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	key := protocol.NewClientKey(1)
	ensureCounterRows(t, store, key, protocol.NewListenerKey(2))
	sample := func(epoch uint64, up, down int64) state.CounterBatchResult {
		t.Helper()
		result, err := store.ApplyCounterBatch(ctx, state.CounterBatch{Clients: []state.CounterUpdate{
			{Key: key, Present: true, UpBytes: up, DownBytes: down, CounterEpoch: epoch},
		}}, 10)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	sample(1, 600, 400)
	headroom := int64(500)
	if err := store.ApplyQuota(ctx, key, state.QuotaGrant{BaselineBytes: 1000, HeadroomBytes: &headroom}, 11); err != nil {
		t.Fatal(err)
	}
	if result := sample(2, 0, 0); result.GateChanged {
		t.Fatal("a restarted core's first sample changed the quota gate")
	}
	client, err := store.Client(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if client.Gate != protocol.GateArmed {
		t.Fatalf("gate after a core restart = %q, want armed", client.Gate)
	}
	// 499 bytes into a 500-byte grant, spread over two processes.
	if result := sample(2, 300, 199); result.GateChanged {
		t.Fatal("gate changed one byte below the ceiling")
	}
	if result := sample(3, 1, 0); !result.GateChanged {
		t.Fatal("reaching the ceiling in a later process did not change the gate")
	}
	client, _ = store.Client(ctx, key)
	if client.Gate != protocol.GateClosed || client.UpBytes+client.DownBytes != 1500 {
		t.Fatalf("client at the ceiling = %+v", client)
	}
}

// A client removed from the node and attached again starts a new counter. It
// must not reuse the epoch of the one that was deleted, or the panel would
// subtract a baseline that belongs to the old counter.
func TestARecreatedRowReportsANewCounterEpoch(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	key := protocol.NewClientKey(1)
	listenerKey := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, key, listenerKey)
	if err := store.UpdateCounters(ctx, state.CounterUpdate{Key: key, Present: true, UpBytes: 900, DownBytes: 900, CounterEpoch: 4}, 2); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteClient(ctx, key); err != nil {
		t.Fatal(err)
	}
	ensureCounterRows(t, store, key, listenerKey)
	client, err := store.Client(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if client.CounterEpoch != 0 || client.UpBytes != 0 {
		t.Fatalf("recreated client before its first sample = %+v", client)
	}
	if err := store.UpdateCounters(ctx, state.CounterUpdate{Key: key, Present: true, UpBytes: 3, DownBytes: 4, CounterEpoch: 6}, 3); err != nil {
		t.Fatal(err)
	}
	client, _ = store.Client(ctx, key)
	if client.CounterEpoch != 6 || client.UpBytes != 3 || client.DownBytes != 4 {
		t.Fatalf("recreated client = %+v, want a counter from zero under epoch 6", client)
	}
}

// sing-box totals come from the node's own connection journal, which keeps
// receiving events after the last observation of a process. When the next
// process appears, what the journal holds beyond that observation is added to
// the counters once, and the new process counts from zero.
func TestCoreTrafficTailOfTheLastObservedProcessFoldsIntoTheCounters(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	client := protocol.NewClientKey(1)
	listener := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, client, listener)
	event := func(connection string, absolute bool, up, down int64) state.CoreTrafficEvent {
		return state.CoreTrafficEvent{
			ConnectionID: connection, ClientKey: client, ListenerKey: listener, SourceIP: "192.0.2.1",
			Absolute: absolute, UpBytes: up, DownBytes: down,
		}
	}
	if err := store.ApplyCoreTrafficEvents(ctx, "process-a", true, []state.CoreTrafficEvent{event("c1", true, 10, 20)}); err != nil {
		t.Fatal(err)
	}
	observe(t, store, "process-a", client, listener) // 10/20 reported
	// Journaled after the last observation of process-a.
	if err := store.ApplyCoreTrafficEvents(ctx, "process-a", false, []state.CoreTrafficEvent{event("c1", false, 5, 10)}); err != nil {
		t.Fatal(err)
	}
	firstEpoch := counterEpochOf(t, store, client)

	if err := store.ApplyCoreTrafficEvents(ctx, "process-b", true, []state.CoreTrafficEvent{event("c2", true, 4, 4)}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.CoreTrafficSnapshot(ctx, "process-b")
	if err != nil {
		t.Fatal(err)
	}
	if got := snapshot.Clients[client]; got.UpBytes != 4 || got.DownBytes != 4 {
		t.Fatalf("new process snapshot = %+v, want its own 4/4", got)
	}
	if got := snapshot.Listeners[listener]; got.UpBytes != 4 || got.DownBytes != 4 {
		t.Fatalf("new process listener snapshot = %+v, want its own 4/4", got)
	}
	assertCounters(t, store, client, listener, 15, 30, firstEpoch)

	observe(t, store, "process-b", client, listener)
	assertCounters(t, store, client, listener, 19, 34, firstEpoch)
	// A second reset of the same process must not fold anything again.
	if err := store.ApplyCoreTrafficEvents(ctx, "process-b", true, []state.CoreTrafficEvent{event("c2", true, 4, 4)}); err != nil {
		t.Fatal(err)
	}
	observe(t, store, "process-b", client, listener)
	assertCounters(t, store, client, listener, 19, 34, firstEpoch)
}

// A collection reads the journal and persists the sample in two steps. The
// next process can appear in between and fold the old one's tail first. The
// sample that arrives afterwards is of a finished process and smaller than what
// the row already holds: it is stale, not a rollback, and must neither fail the
// whole observation nor change anything.
func TestASampleOfAProcessWhoseTailWasFoldedIsSkipped(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	client := protocol.NewClientKey(1)
	listener := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, client, listener)
	event := func(connection string, absolute bool, up, down int64) state.CoreTrafficEvent {
		return state.CoreTrafficEvent{
			ConnectionID: connection, ClientKey: client, ListenerKey: listener, SourceIP: "192.0.2.1",
			Absolute: absolute, UpBytes: up, DownBytes: down,
		}
	}
	if err := store.ApplyCoreTrafficEvents(ctx, "process-a", true, []state.CoreTrafficEvent{event("c1", true, 10, 20)}); err != nil {
		t.Fatal(err)
	}
	observe(t, store, "process-a", client, listener)
	if err := store.ApplyCoreTrafficEvents(ctx, "process-a", false, []state.CoreTrafficEvent{event("c1", false, 2, 5)}); err != nil {
		t.Fatal(err)
	}
	// A collection of process-a has read 12/25 and claimed its epoch...
	epochA, err := store.ClaimCoreCounterEpoch(ctx, "process-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyCoreTrafficEvents(ctx, "process-a", false, []state.CoreTrafficEvent{event("c1", false, 3, 5)}); err != nil {
		t.Fatal(err)
	}
	// ...when process-b appears and folds process-a's tail, 15/30.
	if err := store.ApplyCoreTrafficEvents(ctx, "process-b", true, []state.CoreTrafficEvent{event("c2", true, 4, 4)}); err != nil {
		t.Fatal(err)
	}
	assertCounters(t, store, client, listener, 15, 30, epochA)

	result, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients:   []state.CounterUpdate{{Key: client, Present: true, UpBytes: 12, DownBytes: 25, CounterEpoch: epochA}},
		Listeners: []state.ListenerCounterUpdate{{Key: listener, Present: true, UpBytes: 12, DownBytes: 25, CounterEpoch: epochA}},
	}, 10)
	if err != nil || result.GateChanged {
		t.Fatalf("stale sample of a folded process: result = %+v, err = %v, want it skipped", result, err)
	}
	assertCounters(t, store, client, listener, 15, 30, epochA)

	observe(t, store, "process-b", client, listener)
	assertCounters(t, store, client, listener, 19, 34, epochA)
	// A process that is still running is not excused: a lower sample is a rollback.
	epochB, err := store.ClaimCoreCounterEpoch(ctx, "process-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients: []state.CounterUpdate{{Key: client, Present: true, UpBytes: 3, DownBytes: 4, CounterEpoch: epochB}},
	}, 11); !errors.Is(err, state.ErrCounterRollback) {
		t.Fatalf("lower sample of a running process: error = %v, want ErrCounterRollback", err)
	}
}

// Switching engines: the journal's old process is no longer the last one the
// counters saw, so how much of it was already counted is unknown. Its tail is
// given up rather than risk counting the process twice.
func TestCoreTrafficTailIsDroppedWhenAnotherProcessWasObservedSince(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	client := protocol.NewClientKey(1)
	listener := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, client, listener)
	event := func(connection string, absolute bool, up, down int64) state.CoreTrafficEvent {
		return state.CoreTrafficEvent{
			ConnectionID: connection, ClientKey: client, ListenerKey: listener, SourceIP: "192.0.2.1",
			Absolute: absolute, UpBytes: up, DownBytes: down,
		}
	}
	if err := store.ApplyCoreTrafficEvents(ctx, "sing-box-a", true, []state.CoreTrafficEvent{event("c1", true, 10, 20)}); err != nil {
		t.Fatal(err)
	}
	observe(t, store, "sing-box-a", client, listener)
	if err := store.ApplyCoreTrafficEvents(ctx, "sing-box-a", false, []state.CoreTrafficEvent{event("c1", false, 5, 10)}); err != nil {
		t.Fatal(err)
	}
	firstEpoch := counterEpochOf(t, store, client)

	// An Xray process runs and is sampled: it counted 1/1 from zero.
	xrayEpoch, err := store.ClaimCoreCounterEpoch(ctx, "xray-b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients:   []state.CounterUpdate{{Key: client, Present: true, UpBytes: 1, DownBytes: 1, CounterEpoch: xrayEpoch}},
		Listeners: []state.ListenerCounterUpdate{{Key: listener, Present: true, UpBytes: 1, DownBytes: 1, CounterEpoch: xrayEpoch}},
	}, 10); err != nil {
		t.Fatal(err)
	}
	assertCounters(t, store, client, listener, 11, 21, firstEpoch)

	// Back to sing-box. Nothing of sing-box-a may be counted again.
	if err := store.ApplyCoreTrafficEvents(ctx, "sing-box-c", true, []state.CoreTrafficEvent{event("c3", true, 2, 3)}); err != nil {
		t.Fatal(err)
	}
	assertCounters(t, store, client, listener, 11, 21, firstEpoch)
	observe(t, store, "sing-box-c", client, listener)
	assertCounters(t, store, client, listener, 13, 24, firstEpoch)
}

// The journal of a process is only a later sample of that process for a row
// that holds an earlier one. A row that was never sampled in it cannot tell how
// much of the journal total is new: a journal written by a binary that carried
// totals from process to process holds everything since the node began. Such a
// row keeps what it has.
func TestCoreTrafficTailIsDroppedForARowNeverSampledInThatProcess(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t, filepath.Join(t.TempDir(), "agent.db"))
	client := protocol.NewClientKey(1)
	listener := protocol.NewListenerKey(2)
	ensureCounterRows(t, store, client, listener)
	// An earlier process was sampled at 100/100.
	earlier, err := store.ClaimCoreCounterEpoch(ctx, "process-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients:   []state.CounterUpdate{{Key: client, Present: true, UpBytes: 100, DownBytes: 100, CounterEpoch: earlier}},
		Listeners: []state.ListenerCounterUpdate{{Key: listener, Present: true, UpBytes: 100, DownBytes: 100, CounterEpoch: earlier}},
	}, 10); err != nil {
		t.Fatal(err)
	}
	// process-b's journal holds 130/130, of which 100/100 is carried from
	// process-a. Its epoch was claimed, but its sample never reached the rows.
	if err := store.ApplyCoreTrafficEvents(ctx, "process-b", true, []state.CoreTrafficEvent{{
		ConnectionID: "c1", ClientKey: client, ListenerKey: listener, SourceIP: "192.0.2.1",
		Absolute: true, UpBytes: 130, DownBytes: 130,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimCoreCounterEpoch(ctx, "process-b"); err != nil {
		t.Fatal(err)
	}
	if err := store.ApplyCoreTrafficEvents(ctx, "process-c", true, nil); err != nil {
		t.Fatal(err)
	}
	assertCounters(t, store, client, listener, 100, 100, earlier)
}

func ensureCounterRows(t *testing.T, store *Store, client protocol.ClientKey, listener protocol.ListenerKey) {
	t.Helper()
	ctx := context.Background()
	if err := store.EnsureClient(ctx, state.ClientIdentity{Key: client, Subject: protocol.NewSubjectKey(3)}, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.EnsureListener(ctx, listener, 1); err != nil {
		t.Fatal(err)
	}
}

// observe does what one telemetry collection does for a sing-box process: it
// claims the process's epoch and persists the journal's totals as its sample.
func observe(t *testing.T, store *Store, identity string, client protocol.ClientKey, listener protocol.ListenerKey) {
	t.Helper()
	ctx := context.Background()
	snapshot, err := store.CoreTrafficSnapshot(ctx, identity)
	if err != nil || !snapshot.Ready {
		t.Fatalf("snapshot of %s = (%+v, %v)", identity, snapshot, err)
	}
	epoch, err := store.ClaimCoreCounterEpoch(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyCounterBatch(ctx, state.CounterBatch{
		Clients: []state.CounterUpdate{{
			Key: client, Present: true, CounterEpoch: epoch,
			UpBytes: snapshot.Clients[client].UpBytes, DownBytes: snapshot.Clients[client].DownBytes,
		}},
		Listeners: []state.ListenerCounterUpdate{{
			Key: listener, Present: true, CounterEpoch: epoch,
			UpBytes: snapshot.Listeners[listener].UpBytes, DownBytes: snapshot.Listeners[listener].DownBytes,
		}},
	}, 10); err != nil {
		t.Fatal(err)
	}
}

func counterEpochOf(t *testing.T, store *Store, key protocol.ClientKey) uint64 {
	t.Helper()
	client, err := store.Client(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	if client.CounterEpoch == 0 {
		t.Fatal("client has no counter epoch yet")
	}
	return client.CounterEpoch
}

func assertCounters(t *testing.T, store *Store, clientKey protocol.ClientKey, listenerKey protocol.ListenerKey, up, down int64, epoch uint64) {
	t.Helper()
	client, err := store.Client(context.Background(), clientKey)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := store.Listener(context.Background(), listenerKey)
	if err != nil {
		t.Fatal(err)
	}
	if client.UpBytes != up || client.DownBytes != down || client.CounterEpoch != epoch {
		t.Fatalf("client = %d/%d epoch %d, want %d/%d epoch %d", client.UpBytes, client.DownBytes, client.CounterEpoch, up, down, epoch)
	}
	if listener.UpBytes != up || listener.DownBytes != down || listener.CounterEpoch != epoch {
		t.Fatalf("listener = %d/%d epoch %d, want %d/%d epoch %d", listener.UpBytes, listener.DownBytes, listener.CounterEpoch, up, down, epoch)
	}
}

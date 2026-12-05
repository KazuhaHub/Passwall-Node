package sqlite

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

// ApplyCounterBatch commits one complete core observation. A rollback in one
// row (or one malformed online IP) rejects the entire instant, so PSP can never
// combine client usage from one sample with listener traffic from another.
func (s *Store) ApplyCounterBatch(ctx context.Context, batch state.CounterBatch, atMS int64) (state.CounterBatchResult, error) {
	if atMS < 0 {
		return state.CounterBatchResult{}, fmt.Errorf("counter batch timestamp must be non-negative")
	}
	if err := validateCounterBatch(batch); err != nil {
		return state.CounterBatchResult{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return state.CounterBatchResult{}, fmt.Errorf("begin counter batch: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	result := state.CounterBatchResult{}
	for _, update := range batch.Clients {
		changed, err := applyClientCounter(ctx, tx, update, atMS)
		if err != nil {
			return state.CounterBatchResult{}, fmt.Errorf("apply counter batch client %s: %w", update.Key, err)
		}
		result.GateChanged = result.GateChanged || changed
	}
	for _, update := range batch.Listeners {
		if err := applyListenerCounter(ctx, tx, update, atMS); err != nil {
			return state.CounterBatchResult{}, fmt.Errorf("apply counter batch listener %s: %w", update.Key, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return state.CounterBatchResult{}, fmt.Errorf("commit counter batch: %w", err)
	}
	return result, nil
}

func validateCounterBatch(batch state.CounterBatch) error {
	clients := make(map[protocol.ClientKey]struct{}, len(batch.Clients))
	for _, update := range batch.Clients {
		if _, exists := clients[update.Key]; exists {
			return fmt.Errorf("counter batch repeats client %s", update.Key)
		}
		clients[update.Key] = struct{}{}
	}
	listeners := make(map[protocol.ListenerKey]struct{}, len(batch.Listeners))
	for _, update := range batch.Listeners {
		if _, exists := listeners[update.Key]; exists {
			return fmt.Errorf("counter batch repeats listener %s", update.Key)
		}
		listeners[update.Key] = struct{}{}
	}
	return nil
}

const (
	ledgerClient   = "client"
	ledgerListener = "listener"
)

// ensureCounterLedger creates the table that makes counters cumulative across
// core processes: for each client and listener row, the last sample read from
// a core process and that process's epoch.
//
// IT IS DELIBERATELY NOT A SCHEMA VERSION. Remote upgrade and its rollback are
// only allowed between binaries of the same state schema, and a new version
// would make this change a manual one on every node. The table is additive
// instead, and the database stays valid for both kinds of binary:
//
//   - A binary without it ignores the table. It overwrites a row's counters
//     with its own raw sample under a newer epoch, as it always did; the panel
//     reads that as a counter reset.
//   - This binary reads a row with no ledger entry, or with one older than the
//     row's epoch, as written by such a binary: the row's counters are that
//     binary's last raw sample. See ledgerRow.
func (s *Store) ensureCounterLedger(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS counter_ledger (
			kind TEXT NOT NULL CHECK (kind IN ('client', 'listener')),
			object_key TEXT NOT NULL,
			raw_up_bytes INTEGER NOT NULL CHECK (raw_up_bytes >= 0),
			raw_down_bytes INTEGER NOT NULL CHECK (raw_down_bytes >= 0),
			process_epoch BLOB NOT NULL CHECK (length(process_epoch) = 8),
			finished INTEGER NOT NULL DEFAULT 0 CHECK (finished IN (0, 1)),
			PRIMARY KEY (kind, object_key)
		) STRICT`); err != nil {
		return fmt.Errorf("create counter ledger: %w", err)
	}
	return nil
}

// counterRow is the counter part of a client or listener row.
//
// Up and Down are what the node reports: everything the row has carried on
// this node, across core processes. RawUp and RawDown are the last sample read
// from the core process ProcessEpoch names, which is what the next sample of
// that process is measured against. CounterEpoch is the epoch the row is
// reported under: the process epoch of its first sample, and never changed
// afterwards, so that a core restart is not a counter reset to the panel.
//
// Finished says that RawUp and RawDown are the last word of their process: its
// journal was closed and added in full. A sample of that process that arrives
// afterwards was read before the journal closed. It is stale, not a rollback.
type counterRow struct {
	Up, Down       int64
	RawUp, RawDown int64
	CounterEpoch   uint64
	ProcessEpoch   uint64
	Finished       bool
}

// staleSample reports whether a sample belongs to a process whose final total
// the row already holds.
func (row counterRow) staleSample(processEpoch uint64) bool {
	return row.Finished && processEpoch == row.ProcessEpoch
}

// ledgerRow joins a row's reported counters with its ledger entry.
//
// The entry is the row's own only if it is at least as new as the epoch the
// row is reported under: this binary never lets a process epoch fall behind
// that. Without such an entry the row was last written by a binary that keeps
// no ledger, or has never been sampled, and its counters are themselves the
// last raw sample of the process its epoch names. An entry left behind by a
// row that such a binary deleted and a later roster created again is ignored
// the same way, because a row that was never sampled has no epoch.
func ledgerRow(up, down int64, counterEpoch uint64, rawUp, rawDown sql.NullInt64, processEpoch []byte, finished sql.NullInt64) (counterRow, error) {
	row := counterRow{Up: up, Down: down, RawUp: up, RawDown: down, CounterEpoch: counterEpoch, ProcessEpoch: counterEpoch}
	if !rawUp.Valid || !rawDown.Valid || counterEpoch == 0 {
		return row, nil
	}
	epoch, err := decodeUint64(processEpoch)
	if err != nil {
		return counterRow{}, err
	}
	if epoch < counterEpoch {
		return row, nil
	}
	row.RawUp, row.RawDown, row.ProcessEpoch = rawUp.Int64, rawDown.Int64, epoch
	row.Finished = finished.Valid && finished.Int64 != 0
	return row, nil
}

func saveCounterLedger(ctx context.Context, tx *sql.Tx, kind, key string, row counterRow) error {
	finished := 0
	if row.Finished {
		finished = 1
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO counter_ledger (kind, object_key, raw_up_bytes, raw_down_bytes, process_epoch, finished)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(kind, object_key) DO UPDATE SET
			raw_up_bytes = excluded.raw_up_bytes, raw_down_bytes = excluded.raw_down_bytes,
			process_epoch = excluded.process_epoch, finished = excluded.finished`,
		kind, key, row.RawUp, row.RawDown, encodeUint64(row.ProcessEpoch), finished)
	return err
}

// foldSample adds one sample of a core process to a row. A core counts from
// zero when it starts, so a sample from a later process is new traffic in
// full, and a sample from the same process is new by what it grew. A sample
// that is older than the row, or smaller within one process, is a rollback.
func foldSample(row counterRow, rawUp, rawDown int64, processEpoch uint64) (counterRow, error) {
	if processEpoch < row.ProcessEpoch ||
		(processEpoch == row.ProcessEpoch && (rawUp < row.RawUp || rawDown < row.RawDown)) {
		return counterRow{}, state.ErrCounterRollback
	}
	deltaUp, deltaDown := rawUp, rawDown
	if processEpoch == row.ProcessEpoch {
		deltaUp, deltaDown = rawUp-row.RawUp, rawDown-row.RawDown
	}
	up, okUp := addBytes(row.Up, deltaUp)
	down, okDown := addBytes(row.Down, deltaDown)
	if !okUp || !okDown {
		return counterRow{}, fmt.Errorf("cumulative counter overflows int64")
	}
	next := counterRow{
		Up: up, Down: down, RawUp: rawUp, RawDown: rawDown,
		CounterEpoch: row.CounterEpoch, ProcessEpoch: processEpoch,
	}
	if next.CounterEpoch == 0 {
		next.CounterEpoch = processEpoch
	}
	return next, nil
}

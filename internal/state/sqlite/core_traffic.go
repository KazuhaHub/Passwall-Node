package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"

	"github.com/KazuhaHub/passwall-node/v4/internal/state"
	"github.com/KazuhaHub/passwall-protocol/protocol"
)

const retainedClosedCoreConnections = 2000

func (s *Store) ApplyCoreTrafficEvents(ctx context.Context, processIdentity string, reset bool, events []state.CoreTrafficEvent) error {
	if err := validateProcessIdentity(processIdentity); err != nil {
		return err
	}
	for index, event := range events {
		if err := validateCoreTrafficEvent(event); err != nil {
			return fmt.Errorf("core traffic event %d: %w", index, err)
		}
		if reset && !event.Absolute {
			return fmt.Errorf("core traffic event %d: reset snapshots require absolute events", index)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin core traffic events: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if reset {
		if err := verifyCoreTrafficResetCoverage(ctx, tx, processIdentity, events); err != nil {
			return err
		}
	}
	if err := prepareCoreTrafficStream(ctx, tx, processIdentity, reset); err != nil {
		return err
	}
	for _, event := range events {
		if err := applyCoreTrafficEvent(ctx, tx, processIdentity, event); err != nil {
			return fmt.Errorf("apply core traffic connection %s: %w", event.ConnectionID, err)
		}
	}
	if reset {
		if _, err := tx.ExecContext(ctx, `UPDATE core_traffic_stream SET ready = 1 WHERE id = 1 AND process_identity = ?`, processIdentity); err != nil {
			return fmt.Errorf("mark core traffic stream ready: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM core_connection_traffic
		WHERE process_identity = ? AND closed = 1 AND rowid NOT IN (
			SELECT rowid FROM core_connection_traffic
			WHERE process_identity = ? AND closed = 1
			ORDER BY closed_at_ms DESC, rowid DESC LIMIT ?
		)`, processIdentity, processIdentity, retainedClosedCoreConnections); err != nil {
		return fmt.Errorf("prune core connection ledger: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit core traffic events: %w", err)
	}
	return nil
}

func verifyCoreTrafficResetCoverage(ctx context.Context, tx *sql.Tx, identity string, events []state.CoreTrafficEvent) error {
	var current string
	var ready int
	err := tx.QueryRowContext(ctx, `SELECT process_identity, ready FROM core_traffic_stream WHERE id = 1`).Scan(&current, &ready)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read core traffic stream before reset: %w", err)
	}
	if current != identity || ready != 1 {
		return nil
	}
	seen := make(map[string]struct{}, len(events))
	for _, event := range events {
		seen[event.ConnectionID] = struct{}{}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT connection_id FROM core_connection_traffic WHERE process_identity = ? AND closed = 0`, identity)
	if err != nil {
		return fmt.Errorf("query open core connections before reset: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var connectionID string
		if err := rows.Scan(&connectionID); err != nil {
			return fmt.Errorf("scan open core connection before reset: %w", err)
		}
		if _, exists := seen[connectionID]; !exists {
			return fmt.Errorf("%w: open connection %s is absent from the reset snapshot", state.ErrCoreTrafficGap, connectionID)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate open core connections before reset: %w", err)
	}
	return nil
}

func (s *Store) CoreTrafficSnapshot(ctx context.Context, processIdentity string) (state.CoreTrafficSnapshot, error) {
	if err := validateProcessIdentity(processIdentity); err != nil {
		return state.CoreTrafficSnapshot{}, err
	}
	var storedIdentity string
	var ready int
	if err := s.db.QueryRowContext(ctx, `SELECT process_identity, ready FROM core_traffic_stream WHERE id = 1`).Scan(&storedIdentity, &ready); errors.Is(err, sql.ErrNoRows) {
		return state.CoreTrafficSnapshot{}, nil
	} else if err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("read core traffic stream: %w", err)
	}
	if storedIdentity != processIdentity || ready != 1 {
		return state.CoreTrafficSnapshot{}, nil
	}
	result := state.CoreTrafficSnapshot{
		Ready: true, Clients: make(map[protocol.ClientKey]state.CoreTrafficValue),
		Listeners: make(map[protocol.ListenerKey]state.CoreTrafficValue),
		Forwards:  make(map[protocol.ForwardKey]state.CoreTrafficValue),
		Links:     make(map[protocol.LinkKey]state.CoreTrafficValue),
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT client_key, up_bytes, down_bytes FROM core_client_traffic WHERE process_identity = ?`, processIdentity)
	if err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("query core client traffic: %w", err)
	}
	for rows.Next() {
		var key protocol.ClientKey
		var value state.CoreTrafficValue
		if err := rows.Scan(&key, &value.UpBytes, &value.DownBytes); err != nil {
			rows.Close()
			return state.CoreTrafficSnapshot{}, fmt.Errorf("scan core client traffic: %w", err)
		}
		result.Clients[key] = value
	}
	if err := rows.Close(); err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("close core client traffic: %w", err)
	}
	rows, err = s.db.QueryContext(ctx, `
		SELECT listener_key, up_bytes, down_bytes FROM core_listener_traffic WHERE process_identity = ?`, processIdentity)
	if err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("query core listener traffic: %w", err)
	}
	for rows.Next() {
		var key string
		var value state.CoreTrafficValue
		if err := rows.Scan(&key, &value.UpBytes, &value.DownBytes); err != nil {
			rows.Close()
			return state.CoreTrafficSnapshot{}, fmt.Errorf("scan core listener traffic: %w", err)
		}
		// One table holds all three kinds of aggregate; the key says which.
		switch {
		case strings.HasPrefix(key, "fwd_"):
			result.Forwards[protocol.ForwardKey(key)] = value
		case strings.HasPrefix(key, "lnk_"):
			result.Links[protocol.LinkKey(key)] = value
		default:
			result.Listeners[protocol.ListenerKey(key)] = value
		}
	}
	if err := rows.Close(); err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("close core listener traffic: %w", err)
	}
	rows, err = s.db.QueryContext(ctx, `
		SELECT client_key, source_ip FROM core_connection_traffic
		WHERE process_identity = ? AND closed = 0 AND client_key != '' ORDER BY client_key, source_ip`, processIdentity)
	if err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("query live core connection IPs: %w", err)
	}
	seenIP := make(map[protocol.ClientKey]map[string]struct{})
	for rows.Next() {
		var key protocol.ClientKey
		var sourceIP string
		if err := rows.Scan(&key, &sourceIP); err != nil {
			rows.Close()
			return state.CoreTrafficSnapshot{}, fmt.Errorf("scan live core connection IP: %w", err)
		}
		if seenIP[key] == nil {
			seenIP[key] = make(map[string]struct{})
		}
		seenIP[key][sourceIP] = struct{}{}
	}
	if err := rows.Close(); err != nil {
		return state.CoreTrafficSnapshot{}, fmt.Errorf("close live core connection IPs: %w", err)
	}
	for key, addresses := range seenIP {
		value := result.Clients[key]
		for address := range addresses {
			value.LiveIPs = append(value.LiveIPs, address)
		}
		sort.Strings(value.LiveIPs)
		result.Clients[key] = value
	}
	return result, nil
}

func prepareCoreTrafficStream(ctx context.Context, tx *sql.Tx, identity string, reset bool) error {
	var current string
	var ready int
	err := tx.QueryRowContext(ctx, `SELECT process_identity, ready FROM core_traffic_stream WHERE id = 1`).Scan(&current, &ready)
	if errors.Is(err, sql.ErrNoRows) {
		if !reset {
			return errors.New("core traffic stream requires an initial reset")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO core_traffic_stream (id, process_identity, ready) VALUES (1, ?, 0)`, identity); err != nil {
			return fmt.Errorf("create core traffic stream: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read core traffic stream: %w", err)
	}
	if current == identity {
		if !reset && ready != 1 {
			return errors.New("core traffic stream is not initialized")
		}
		return nil
	}
	if !reset {
		return errors.New("new core process traffic stream requires an initial reset")
	}
	// The journal of the prior process may hold traffic that no observation
	// has read yet. Add it to the durable counters before the journal is
	// replaced; the new process then counts from zero, like any core.
	if err := foldCoreTrafficTail(ctx, tx, current); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM core_connection_traffic`); err != nil {
		return fmt.Errorf("replace core connection ledger: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM core_client_traffic WHERE process_identity != ?`, identity); err != nil {
		return fmt.Errorf("prune prior core client traffic: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM core_listener_traffic WHERE process_identity != ?`, identity); err != nil {
		return fmt.Errorf("prune prior core listener traffic: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE core_traffic_stream SET process_identity = ?, ready = 0 WHERE id = 1`, identity); err != nil {
		return fmt.Errorf("replace core traffic stream: %w", err)
	}
	return nil
}

// foldCoreTrafficTail adds what the journal of a finished process holds beyond
// its last observation to the client and listener counters.
//
// It does so only when that process is the last one the counters sampled, and
// only for a row that holds a sample of it. Then the journal total is simply a
// later sample of the same process. If another process was sampled since (the
// node ran a different engine in between), or this one never reached the row,
// nothing says how much of the journal the row already counted: a journal
// written by a binary that carried totals from process to process holds far
// more than this process's own. The tail is given up then. Losing the last
// moments of a process is the lesser error next to counting it twice.
//
// The quota gate is left as it was. The next observation derives it from the
// new total and reports the change, which is what makes the core converge on
// it; writing it here would hide that change.
func foldCoreTrafficTail(ctx context.Context, tx *sql.Tx, identity string) error {
	var sampledIdentity string
	var encoded []byte
	err := tx.QueryRowContext(ctx, `SELECT process_identity, counter_epoch FROM core_counter_epoch WHERE id = 1`).Scan(&sampledIdentity, &encoded)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && sampledIdentity != identity) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read core counter epoch for the journal tail: %w", err)
	}
	processEpoch, err := decodeUint64(encoded)
	if err != nil {
		return fmt.Errorf("decode core counter epoch for the journal tail: %w", err)
	}
	type total struct {
		key      string
		up, down int64
	}
	read := func(query string) ([]total, error) {
		rows, err := tx.QueryContext(ctx, query, identity)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var totals []total
		for rows.Next() {
			var item total
			if err := rows.Scan(&item.key, &item.up, &item.down); err != nil {
				return nil, err
			}
			totals = append(totals, item)
		}
		return totals, rows.Err()
	}
	fold := func(kind, table, keyColumn string, totals []total) error {
		for _, item := range totals {
			var up, down int64
			var counterEpoch, rowProcessEpoch []byte
			var rawUp, rawDown, finished sql.NullInt64
			err := tx.QueryRowContext(ctx, fmt.Sprintf(`
				SELECT up_bytes, down_bytes, counter_epoch, raw_up_bytes, raw_down_bytes, process_epoch, finished
				FROM %s LEFT JOIN counter_ledger ON kind = ? AND object_key = %s
				WHERE %s = ?`, table, keyColumn, keyColumn), kind, item.key).
				Scan(&up, &down, &counterEpoch, &rawUp, &rawDown, &rowProcessEpoch, &finished)
			if errors.Is(err, sql.ErrNoRows) {
				continue // the object left the node; nothing reports it any more
			}
			if err != nil {
				return err
			}
			reported, err := decodeUint64(counterEpoch)
			if err != nil {
				return err
			}
			row, err := ledgerRow(up, down, reported, rawUp, rawDown, rowProcessEpoch, finished)
			if err != nil {
				return err
			}
			if row.ProcessEpoch != processEpoch {
				// The row holds no sample of this process, so the journal
				// total cannot be read as growth since one. See above.
				continue
			}
			folded, err := foldSample(row, item.up, item.down, processEpoch)
			if errors.Is(err, state.ErrCounterRollback) {
				folded, err = row, nil // the row is already ahead of the journal
			}
			if err != nil {
				return fmt.Errorf("%s: %w", item.key, err)
			}
			// The journal is closed: this is the process's final total. A
			// collection that read the journal before now may still deliver
			// its smaller sample, and must find it marked as stale.
			folded.Finished = true
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`
				UPDATE %s SET up_bytes = ?, down_bytes = ?, counter_epoch = ? WHERE %s = ?`, table, keyColumn),
				folded.Up, folded.Down, encodeUint64(folded.CounterEpoch), item.key); err != nil {
				return err
			}
			if err := saveCounterLedger(ctx, tx, kind, item.key, folded); err != nil {
				return err
			}
		}
		return nil
	}
	clients, err := read(`SELECT client_key, up_bytes, down_bytes FROM core_client_traffic WHERE process_identity = ?`)
	if err != nil {
		return fmt.Errorf("read the journal tail of clients: %w", err)
	}
	if err := fold(ledgerClient, "client_runtime", "client_key", clients); err != nil {
		return fmt.Errorf("fold the journal tail of clients: %w", err)
	}
	// One table holds listeners and transit objects. Only listeners have a
	// durable counter: a transit object's totals belong to the process that
	// counted them and are reported under its epoch.
	listeners, err := read(`
		SELECT listener_key, up_bytes, down_bytes FROM core_listener_traffic
		WHERE process_identity = ? AND substr(listener_key, 1, 4) = 'lst_'`)
	if err != nil {
		return fmt.Errorf("read the journal tail of listeners: %w", err)
	}
	if err := fold(ledgerListener, "listener_runtime", "listener_key", listeners); err != nil {
		return fmt.Errorf("fold the journal tail of listeners: %w", err)
	}
	return nil
}

func applyCoreTrafficEvent(ctx context.Context, tx *sql.Tx, identity string, event state.CoreTrafficEvent) error {
	var storedClient protocol.ClientKey
	var storedListener protocol.ListenerKey
	var storedIP string
	var storedUp, storedDown int64
	var storedClosed int
	err := tx.QueryRowContext(ctx, `
		SELECT client_key, listener_key, source_ip, up_bytes, down_bytes, closed
		FROM core_connection_traffic WHERE process_identity = ? AND connection_id = ?`, identity, event.ConnectionID,
	).Scan(&storedClient, &storedListener, &storedIP, &storedUp, &storedDown, &storedClosed)
	missing := errors.Is(err, sql.ErrNoRows)
	if err != nil && !missing {
		return fmt.Errorf("read connection ledger: %w", err)
	}
	if missing && !event.Absolute {
		return errors.New("delta arrived before absolute connection metadata")
	}
	clientKey, listenerKey, sourceIP := event.ClientKey, event.ListenerKey, event.SourceIP
	if event.Transit != "" {
		// A relayed connection is stored under its transit key, in the
		// listener column, with no client and no source.
		listenerKey = protocol.ListenerKey(event.Transit)
	}
	if !missing {
		if clientKey != "" && clientKey != storedClient || listenerKey != "" && listenerKey != storedListener || sourceIP != "" && sourceIP != storedIP {
			return errors.New("connection identity metadata changed")
		}
		clientKey, listenerKey, sourceIP = storedClient, storedListener, storedIP
		if storedClosed == 1 && !event.Closed {
			return errors.New("closed connection received a later open event")
		}
	}
	up, down := event.UpBytes, event.DownBytes
	if !event.Absolute {
		var ok bool
		up, ok = addNonNegative(storedUp, event.UpBytes)
		if !ok {
			return errors.New("connection uplink counter overflow")
		}
		down, ok = addNonNegative(storedDown, event.DownBytes)
		if !ok {
			return errors.New("connection downlink counter overflow")
		}
	} else if !missing && (up < storedUp || down < storedDown) {
		return errors.New("absolute connection counter moved backwards")
	}
	deltaUp, deltaDown := up-storedUp, down-storedDown
	if missing {
		deltaUp, deltaDown = up, down
	}
	if event.Transit == "" {
		if err := incrementCoreAggregate(ctx, tx, "core_client_traffic", "client_key", identity, string(clientKey), deltaUp, deltaDown); err != nil {
			return err
		}
	}
	if err := incrementCoreAggregate(ctx, tx, "core_listener_traffic", "listener_key", identity, string(listenerKey), deltaUp, deltaDown); err != nil {
		return err
	}
	if event.EgressLink != "" {
		// The link is not part of the connection's stored identity; the same
		// delta that counts for the user counts for the link it left through.
		if err := incrementCoreAggregate(ctx, tx, "core_listener_traffic", "listener_key", identity, string(event.EgressLink), deltaUp, deltaDown); err != nil {
			return err
		}
	}
	closed := 0
	if event.Closed || storedClosed == 1 {
		closed = 1
	}
	closedAt := event.ClosedAtMS
	if closedAt == 0 && !missing && storedClosed == 1 {
		_ = tx.QueryRowContext(ctx, `SELECT closed_at_ms FROM core_connection_traffic WHERE process_identity = ? AND connection_id = ?`, identity, event.ConnectionID).Scan(&closedAt)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO core_connection_traffic
			(process_identity, connection_id, client_key, listener_key, source_ip, up_bytes, down_bytes, closed, closed_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(process_identity, connection_id) DO UPDATE SET
			up_bytes = excluded.up_bytes, down_bytes = excluded.down_bytes,
			closed = excluded.closed, closed_at_ms = excluded.closed_at_ms`,
		identity, event.ConnectionID, clientKey, listenerKey, sourceIP, up, down, closed, closedAt,
	); err != nil {
		return fmt.Errorf("write connection ledger: %w", err)
	}
	return nil
}

func incrementCoreAggregate(ctx context.Context, tx *sql.Tx, table, keyColumn, identity, key string, up, down int64) error {
	var currentUp, currentDown int64
	query := fmt.Sprintf(`SELECT up_bytes, down_bytes FROM %s WHERE process_identity = ? AND %s = ?`, table, keyColumn)
	err := tx.QueryRowContext(ctx, query, identity, key).Scan(&currentUp, &currentDown)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read core traffic aggregate: %w", err)
	}
	newUp, ok := addNonNegative(currentUp, up)
	if !ok {
		return errors.New("core uplink aggregate overflow")
	}
	newDown, ok := addNonNegative(currentDown, down)
	if !ok {
		return errors.New("core downlink aggregate overflow")
	}
	statement := fmt.Sprintf(`
		INSERT INTO %s (process_identity, %s, up_bytes, down_bytes) VALUES (?, ?, ?, ?)
		ON CONFLICT(process_identity, %s) DO UPDATE SET up_bytes = excluded.up_bytes, down_bytes = excluded.down_bytes`,
		table, keyColumn, keyColumn)
	if _, err := tx.ExecContext(ctx, statement, identity, key, newUp, newDown); err != nil {
		return fmt.Errorf("write core traffic aggregate: %w", err)
	}
	return nil
}

func validateProcessIdentity(identity string) error {
	if strings.TrimSpace(identity) == "" || strings.TrimSpace(identity) != identity || len(identity) > 512 {
		return errors.New("core process identity must contain 1..512 canonical bytes")
	}
	return nil
}

func validateCoreTrafficEvent(event state.CoreTrafficEvent) error {
	if strings.TrimSpace(event.ConnectionID) == "" || strings.TrimSpace(event.ConnectionID) != event.ConnectionID || len(event.ConnectionID) > 128 {
		return errors.New("connection ID must contain 1..128 canonical bytes")
	}
	if event.Transit != "" {
		if event.ClientKey != "" || event.ListenerKey != "" || event.SourceIP != "" || event.EgressLink != "" {
			return errors.New("transit event must not carry a client, listener, source IP or egress link")
		}
		if _, err := protocol.ForwardKey(event.Transit).RowID(); err != nil {
			if _, linkErr := protocol.LinkKey(event.Transit).RowID(); linkErr != nil {
				return fmt.Errorf("transit key %q is neither a forward nor a link key", event.Transit)
			}
		}
	} else {
		if _, err := event.ClientKey.RowID(); err != nil {
			return fmt.Errorf("client key: %w", err)
		}
		if _, err := event.ListenerKey.RowID(); err != nil {
			return fmt.Errorf("listener key: %w", err)
		}
		address, err := netip.ParseAddr(event.SourceIP)
		if err != nil || address.String() != event.SourceIP {
			return errors.New("source IP must be canonical")
		}
		if event.EgressLink != "" {
			if _, err := event.EgressLink.RowID(); err != nil {
				return fmt.Errorf("egress link key: %w", err)
			}
		}
	}
	if event.UpBytes < 0 || event.DownBytes < 0 || event.ClosedAtMS < 0 || event.Closed != (event.ClosedAtMS > 0) {
		return errors.New("traffic counters and closed timestamp are invalid")
	}
	return nil
}

func addNonNegative(left, right int64) (int64, bool) {
	if left < 0 || right < 0 || left > math.MaxInt64-right {
		return 0, false
	}
	return left + right, true
}

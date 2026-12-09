// Package history keeps each container's past traffic in SQLite: per-minute
// and per-hour counts by destination, and one row per destination with first
// and last seen. Observe only aggregates in memory; Run writes the
// aggregates every few seconds, so the event path never waits on the disk.
package history

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"blocky/internal/types"
	"github.com/rs/zerolog"
	_ "modernc.org/sqlite" // database/sql driver "sqlite"
)

// Verdict classes stored per destination.
const (
	Allowed  = "allowed"
	Blocked  = "blocked"
	Observed = "observed"
)

// Destination kinds.
const (
	KindDomain = "domain"
	KindIP     = "ip"
	KindIPv6   = "ipv6"
	KindOther  = "other"
)

// Directions, as stored: string(types.DirEgress) and string(types.DirIngress).
const (
	Egress  = "egress"
	Ingress = "ingress"
)

// OtherHost names the row a container's destinations beyond the cap are
// folded into.
const OtherHost = "other destinations"

const (
	schemaVersion    = 2
	flushInterval    = 5 * time.Second
	pruneInterval    = 10 * time.Minute
	minuteRetention  = 2 * time.Hour
	maxPending       = 100_000
	maxIPsPerDest    = 8
	defaultRetention = 7 * 24 * time.Hour
)

// Registry resolves the container of an event. Implemented by the
// reconciler.
type Registry interface {
	Get(id string) (types.Container, bool)
}

// Options bound the store.
type Options struct {
	Retention           time.Duration
	MaxDestPerContainer int
}

type destKey struct {
	container, dir, host string
	port                 uint16
	proto                string
	reply                bool
}

type pendKey struct {
	destKey
	minute int64
}

type pending struct {
	kind                       string
	allowed, blocked, observed int64
	first, last                int64
	verdict                    string
	reason                     types.Reason
	source                     types.NameSource
	ip                         string
}

type destRow struct {
	id   int64
	kind string
	ips  []string
}

// Store is safe for concurrent use.
type Store struct {
	db  *sql.DB
	opt Options
	reg Registry
	log zerolog.Logger
	now func() time.Time

	mu      sync.Mutex
	pend    map[pendKey]*pending
	dropped atomic.Uint64

	purgeMu sync.Mutex
	purge   func(*types.FlowEvent) bool
	purgeCh chan struct{}

	// Only the writer (Run, or flush in tests) touches these.
	dests  map[destKey]*destRow
	counts map[string]int
}

// Open creates or opens the database at path. A database with another
// schema version is recreated empty: history is disposable.
func Open(path string, opt Options, reg Registry, log zerolog.Logger) (*Store, error) {
	if opt.Retention <= 0 {
		opt.Retention = defaultRetention
	}
	if opt.MaxDestPerContainer < 1 {
		opt.MaxDestPerContainer = 1000
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)" +
		"&_pragma=synchronous(NORMAL)&_pragma=auto_vacuum(INCREMENTAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	s := &Store{
		db: db, opt: opt, reg: reg, log: log, now: time.Now,
		pend:    map[pendKey]*pending{},
		purgeCh: make(chan struct{}, 1),
		dests:   map[destKey]*destRow{},
		counts:  map[string]int{},
	}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("history %s: %w", path, err)
	}
	if err := s.loadCounts(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("history %s: %w", path, err)
	}
	return s, nil
}

const schema = `
CREATE TABLE dests (
	id INTEGER PRIMARY KEY,
	container TEXT NOT NULL,
	direction TEXT NOT NULL,
	host TEXT NOT NULL,
	kind TEXT NOT NULL,
	port INTEGER NOT NULL,
	proto TEXT NOT NULL,
	reply INTEGER NOT NULL,
	ips TEXT NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	verdict TEXT NOT NULL,
	reason TEXT NOT NULL,
	name_source TEXT NOT NULL,
	UNIQUE (container, direction, host, port, proto, reply)
);
CREATE INDEX dests_host ON dests (host);
CREATE TABLE minutes (
	dest INTEGER NOT NULL, ts INTEGER NOT NULL,
	allowed INTEGER NOT NULL, blocked INTEGER NOT NULL, observed INTEGER NOT NULL,
	PRIMARY KEY (dest, ts)
) WITHOUT ROWID;
CREATE INDEX minutes_ts ON minutes (ts);
CREATE TABLE hours (
	dest INTEGER NOT NULL, ts INTEGER NOT NULL,
	allowed INTEGER NOT NULL, blocked INTEGER NOT NULL, observed INTEGER NOT NULL,
	PRIMARY KEY (dest, ts)
) WITHOUT ROWID;
CREATE INDEX hours_ts ON hours (ts);
`

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	if v == schemaVersion {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range []string{"dests", "minutes", "hours"} {
		if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + t); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) loadCounts() error {
	rows, err := s.db.Query(`SELECT container, COUNT(*) FROM dests WHERE kind != ? GROUP BY container`, KindOther)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c string
		var n int
		if err := rows.Scan(&c, &n); err != nil {
			return err
		}
		s.counts[c] = n
	}
	return rows.Err()
}

// Close closes the database. Call it after Run returned.
func (s *Store) Close() error { return s.db.Close() }

// Dropped is the number of events not recorded because too many distinct
// destinations arrived between two writes.
func (s *Store) Dropped() uint64 { return s.dropped.Load() }

// exposes reports whether inbound ("8080/tcp", ...) holds port/proto,
// without allocating: Observe runs under the hub lock for every event.
func exposes(inbound []string, port uint16, proto string) bool {
	for _, e := range inbound {
		i := strings.IndexByte(e, '/')
		if i < 0 || e[i+1:] != proto {
			continue
		}
		if n, err := strconv.Atoi(e[:i]); err == nil && n == int(port) {
			return true
		}
	}
	return false
}

// Observe records one flow event. The tap hub calls it under its lock for
// every event that passed the exclusions, so it only touches memory.
func (s *Store) Observe(ev types.FlowEvent) {
	if ev.ContainerName == "" {
		return
	}
	k, kind := destKey{container: ev.ContainerName, dir: Egress, port: ev.DstPort, proto: ev.Protocol}, KindIP
	var c types.Container
	var known bool
	if s.reg != nil && ev.ContainerID != "" {
		c, known = s.reg.Get(ev.ContainerID)
	}
	switch {
	case ev.Reason == types.ReasonIPv6Blocked:
		k.host, kind = "ipv6", KindIPv6
	case ev.Name != "":
		k.host, kind = strings.ToLower(ev.Name), KindDomain
	default:
		k.host = ev.DstIP
	}
	if ev.Ingress() {
		k.dir = Ingress
	} else if known && ev.SrcPort != 0 && exposes(c.Policy.Inbound, ev.SrcPort, ev.Protocol) {
		k.port, k.reply = ev.SrcPort, true
	}
	verdict := Allowed
	switch {
	case ev.Verdict == types.VerdictDrop:
		verdict = Blocked
	case ev.Ingress(), known && c.Policy.Observe:
		verdict = Observed
	}
	ts := ev.Timestamp
	if ts.IsZero() {
		ts = s.now()
	}
	sec := ts.Unix()
	pk := pendKey{destKey: k, minute: sec - sec%60}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pend[pk]
	if p == nil {
		if len(s.pend) >= maxPending {
			s.dropped.Add(1)
			return
		}
		p = &pending{kind: kind, first: sec}
		s.pend[pk] = p
	}
	switch verdict {
	case Allowed:
		p.allowed++
	case Blocked:
		p.blocked++
	default:
		p.observed++
	}
	p.first = min(p.first, sec)
	if sec >= p.last {
		p.last, p.verdict, p.reason, p.source = sec, verdict, ev.Reason, ev.NameSource
		if ev.DstIP != "" {
			p.ip = ev.DstIP
		}
	}
}

// Purge removes the recorded traffic hidden reports true for, judging each
// destination's allowed and blocked counts as one event. It returns at once;
// Run applies it after writing what is pending.
func (s *Store) Purge(hidden func(*types.FlowEvent) bool) {
	s.purgeMu.Lock()
	s.purge = hidden
	s.purgeMu.Unlock()
	select {
	case s.purgeCh <- struct{}{}:
	default:
	}
}

// Run writes pending aggregates, applies purges and prunes old rows until
// ctx is canceled, then writes what is left.
func (s *Store) Run(ctx context.Context) error {
	flush := time.NewTicker(flushInterval)
	defer flush.Stop()
	prune := time.NewTicker(pruneInterval)
	defer prune.Stop()
	// Writes are short and must not be cut by the shutdown: a canceled
	// write loses the aggregates it took.
	wctx := context.WithoutCancel(ctx)
	s.step(wctx, s.prune, "prune")
	for {
		select {
		case <-ctx.Done():
			s.step(wctx, s.flush, "write")
			return nil
		case <-flush.C:
			s.step(wctx, s.flush, "write")
		case <-prune.C:
			s.step(wctx, s.prune, "prune")
		case <-s.purgeCh:
			s.step(wctx, s.flush, "write")
			s.purgeMu.Lock()
			hidden := s.purge
			s.purgeMu.Unlock()
			if hidden != nil {
				s.step(wctx, func(ctx context.Context) error { return s.applyPurge(ctx, hidden) }, "purge")
			}
		}
	}
}

func (s *Store) step(ctx context.Context, f func(context.Context) error, what string) {
	if err := f(ctx); err != nil {
		s.log.Error().Err(err).Msgf("traffic history %s failed", what)
	}
}

func (s *Store) take() map[pendKey]*pending {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.pend) == 0 {
		return nil
	}
	p := s.pend
	s.pend = make(map[pendKey]*pending, len(p))
	return p
}

// Flush writes what Observe collected. Only for a Store whose Run is not
// running, e.g. in tests.
func (s *Store) Flush(ctx context.Context) error { return s.flush(ctx) }

// flush writes the pending aggregates in one transaction. On failure they
// are lost: history is best effort, and retrying could grow memory without
// bound while the disk is full.
func (s *Store) flush(ctx context.Context) error {
	pend := s.take()
	if len(pend) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	added := map[string]int{}
	var newDests []destKey
	for pk, p := range pend {
		d, err := s.dest(ctx, tx, pk.destKey, p, added, &newDests)
		if err != nil {
			s.forget(newDests)
			return err
		}
		if p.ip != "" && !slices.Contains(d.ips, p.ip) && len(d.ips) < maxIPsPerDest {
			d.ips = append(d.ips, p.ip)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE dests SET ips = ?,
			verdict = CASE WHEN ? >= last_seen THEN ? ELSE verdict END,
			reason = CASE WHEN ? >= last_seen THEN ? ELSE reason END,
			name_source = CASE WHEN ? >= last_seen THEN ? ELSE name_source END,
			last_seen = MAX(last_seen, ?), first_seen = MIN(first_seen, ?) WHERE id = ?`,
			strings.Join(d.ips, " "), p.last, p.verdict, p.last, string(p.reason), p.last, string(p.source),
			p.last, p.first, d.id); err != nil {
			s.forget(newDests)
			return err
		}
		for _, t := range []struct {
			table string
			ts    int64
		}{{"minutes", pk.minute}, {"hours", pk.minute - pk.minute%3600}} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO `+t.table+` (dest, ts, allowed, blocked, observed)
				VALUES (?, ?, ?, ?, ?) ON CONFLICT (dest, ts) DO UPDATE SET
				allowed = allowed + excluded.allowed, blocked = blocked + excluded.blocked,
				observed = observed + excluded.observed`,
				d.id, t.ts, p.allowed, p.blocked, p.observed); err != nil {
				s.forget(newDests)
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		s.forget(newDests)
		return err
	}
	for c, n := range added {
		s.counts[c] += n
	}
	return nil
}

// forget drops destinations inserted by a rolled-back transaction from the
// cache.
func (s *Store) forget(keys []destKey) {
	for _, k := range keys {
		delete(s.dests, k)
	}
}

// dest finds or creates the row for k, folding a container's destinations
// beyond MaxDestPerContainer into its "other" row.
func (s *Store) dest(ctx context.Context, tx *sql.Tx, k destKey, p *pending, added map[string]int, created *[]destKey) (*destRow, error) {
	kind, orig := p.kind, k
	remember := func(d *destRow) {
		if k != orig {
			s.dests[orig] = d
			*created = append(*created, orig)
		}
	}
	for {
		if d, ok := s.dests[k]; ok {
			remember(d)
			return d, nil
		}
		d := &destRow{kind: kind}
		var ips string
		err := tx.QueryRowContext(ctx, `SELECT id, kind, ips FROM dests
			WHERE container = ? AND direction = ? AND host = ? AND port = ? AND proto = ? AND reply = ?`,
			k.container, k.dir, k.host, k.port, k.proto, k.reply).Scan(&d.id, &d.kind, &ips)
		switch {
		case err == nil:
			d.ips = strings.Fields(ips)
			s.dests[k] = d
			remember(d)
			return d, nil
		case !errors.Is(err, sql.ErrNoRows):
			return nil, err
		}
		if kind != KindOther && s.counts[k.container]+added[k.container] >= s.opt.MaxDestPerContainer {
			k, kind = destKey{container: k.container, dir: k.dir, host: OtherHost}, KindOther
			continue
		}
		if err := tx.QueryRowContext(ctx, `INSERT INTO dests
			(container, direction, host, kind, port, proto, reply, ips, first_seen, last_seen, verdict, reason, name_source)
			VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?) RETURNING id`,
			k.container, k.dir, k.host, kind, k.port, k.proto, k.reply, p.first, p.last, p.verdict, string(p.reason),
			string(p.source)).Scan(&d.id); err != nil {
			return nil, err
		}
		if kind != KindOther {
			added[k.container]++
		}
		s.dests[k] = d
		*created = append(*created, k)
		remember(d)
		return d, nil
	}
}

// prune deletes counts older than their retention and the destinations
// left without any.
func (s *Store) prune(ctx context.Context) error {
	now := s.now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM minutes WHERE ts < ?`, now-int64(minuteRetention/time.Second)); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM hours WHERE ts < ?`, now-int64(s.opt.Retention/time.Second)); err != nil {
		return err
	}
	if err := s.dropEmpty(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `PRAGMA incremental_vacuum`)
	return err
}

// dropEmpty deletes destinations without hourly counts and reloads the
// cache.
func (s *Store) dropEmpty(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM minutes WHERE dest NOT IN (SELECT DISTINCT dest FROM hours)`); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM dests WHERE id NOT IN (SELECT DISTINCT dest FROM hours)`); err != nil {
		return err
	}
	s.dests = map[destKey]*destRow{}
	s.counts = map[string]int{}
	return s.loadCounts()
}

func (s *Store) applyPurge(ctx context.Context, hidden func(*types.FlowEvent) bool) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, container, host, kind, port, proto, reply, ips FROM dests WHERE kind != ?`, KindOther)
	if err != nil {
		return err
	}
	type hit struct {
		id          int64
		allow, drop bool
	}
	var hits []hit
	for rows.Next() {
		var id int64
		var container, host, kind, proto, ips string
		var port uint16
		var reply bool
		if err := rows.Scan(&id, &container, &host, &kind, &port, &proto, &reply, &ips); err != nil {
			_ = rows.Close()
			return err
		}
		base := types.FlowEvent{ContainerName: container, Protocol: proto}
		if !reply {
			base.DstPort = port
		}
		addrs := strings.Fields(ips)
		switch kind {
		case KindDomain:
			base.Name = host
		case KindIP:
			addrs = []string{host}
		}
		if len(addrs) == 0 {
			addrs = []string{""}
		}
		hide := func(v types.Verdict) bool {
			for _, ip := range addrs {
				ev := base
				ev.DstIP, ev.Verdict = ip, v
				if !hidden(&ev) {
					return false
				}
			}
			return true
		}
		if h := (hit{id: id, allow: hide(types.VerdictAllow), drop: hide(types.VerdictDrop)}); h.allow || h.drop {
			hits = append(hits, h)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(hits) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, h := range hits {
		for _, table := range []string{"minutes", "hours"} {
			set := "allowed = 0, observed = 0"
			switch {
			case h.allow && h.drop:
				set += ", blocked = 0"
			case h.drop:
				set = "blocked = 0"
			}
			if _, err := tx.ExecContext(ctx, `UPDATE `+table+` SET `+set+` WHERE dest = ?`, h.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE dest = ? AND allowed = 0 AND blocked = 0 AND observed = 0`, h.id); err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.dropEmpty(ctx)
}

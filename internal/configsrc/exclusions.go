package configsrc

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"blocky/internal/exclude"
	"github.com/rs/zerolog"
)

// Exclusion hides matching flows from everything blocky collects. It never
// changes what a policy allows or blocks.
type Exclusion struct {
	// Match is an IPv4 address or range, a port or port range with an
	// optional /tcp or /udp, or a domain (*.example.com for subdomains).
	Match string `json:"match" yaml:"match"`
	// Container limits it to one container name; empty = every container.
	Container string `json:"container,omitempty" yaml:"container"`
	// HideBlocked also hides dropped flows, which stay visible by default.
	HideBlocked bool   `json:"hide_blocked,omitempty" yaml:"hide-blocked"`
	Origin      Origin `json:"origin" yaml:"-"`
	Ref         string `json:"ref,omitempty" yaml:"-"`
}

// Rule compiles the exclusion.
func (e Exclusion) Rule() (exclude.Rule, error) {
	r, err := exclude.Parse(e.Match)
	if err != nil {
		return r, err
	}
	if e.Container != "" && !ValidName(e.Container) {
		return r, fmt.Errorf("invalid container name %q", e.Container)
	}
	r.Container, r.HideBlocked = e.Container, e.HideBlocked
	return r, nil
}

// ID identifies the exclusion by its (canonical) match and container.
func (e Exclusion) ID() string { return exclude.ID(e.Container, e.Match) }

// canonical returns e with its match in canonical form.
func (e Exclusion) canonical() (Exclusion, error) {
	e.Container = strings.TrimSpace(e.Container)
	r, err := e.Rule()
	if err != nil {
		return e, err
	}
	e.Match = r.Match
	return e, nil
}

// ExclusionSource supplies the exclusions of one origin.
type ExclusionSource interface {
	Origin() Origin
	LoadExclusions(ctx context.Context) ([]Exclusion, error)
	// Watch is as Source.Watch.
	Watch(ctx context.Context, changed func()) error
}

// ExclusionWriter is an ExclusionSource the store can change.
type ExclusionWriter interface {
	ExclusionSource
	PutExclusion(ctx context.Context, e Exclusion) error
	DeleteExclusion(ctx context.Context, id string) error
}

// FileExclusions reads the exclusions list of the YAML config file.
type FileExclusions struct{ poller }

// NewFileExclusions returns the exclusions of the YAML file at path, polled
// every interval.
func NewFileExclusions(path string, interval time.Duration) *FileExclusions {
	return &FileExclusions{poller{path: path, interval: interval}}
}

// Origin implements ExclusionSource.
func (f *FileExclusions) Origin() Origin { return OriginFile }

// LoadExclusions implements ExclusionSource.
func (f *FileExclusions) LoadExclusions(context.Context) ([]Exclusion, error) {
	doc, err := f.decode()
	if err != nil || doc.Exclusions == nil {
		return nil, err
	}
	out := *doc.Exclusions
	for i := range out {
		out[i].Origin, out[i].Ref = OriginFile, f.path
	}
	return out, nil
}

// LocalExclusions is a writable exclusion source in a JSON file only blocky
// writes.
type LocalExclusions struct {
	origin Origin
	file   jsonList[Exclusion]
}

// NewLocalExclusions returns a writable exclusion source stored at path.
func NewLocalExclusions(origin Origin, path string) *LocalExclusions {
	return &LocalExclusions{origin: origin, file: jsonList[Exclusion]{path: path}}
}

// Origin implements ExclusionSource.
func (l *LocalExclusions) Origin() Origin { return l.origin }

// Watch implements ExclusionSource. Only blocky changes the file.
func (l *LocalExclusions) Watch(context.Context, func()) error { return nil }

// LoadExclusions implements ExclusionSource.
func (l *LocalExclusions) LoadExclusions(context.Context) ([]Exclusion, error) {
	out, err := l.file.load()
	for i := range out {
		out[i].Origin, out[i].Ref = l.origin, l.file.path
	}
	return out, err
}

// PutExclusion implements ExclusionWriter, replacing any with the same ID.
func (l *LocalExclusions) PutExclusion(_ context.Context, e Exclusion) error {
	e.Origin, e.Ref = l.origin, ""
	return l.file.update(func(list []Exclusion) []Exclusion {
		list = slices.DeleteFunc(list, func(x Exclusion) bool { return x.ID() == e.ID() })
		return append(list, e)
	})
}

// DeleteExclusion implements ExclusionWriter.
func (l *LocalExclusions) DeleteExclusion(_ context.Context, id string) error {
	return l.file.update(func(list []Exclusion) []Exclusion {
		return slices.DeleteFunc(list, func(x Exclusion) bool { return x.ID() == id })
	})
}

// ExclusionEntry is an exclusion as seen in the merged view.
type ExclusionEntry struct {
	Exclusion
	ID   string
	Kind string
	// ShadowedBy is set when a higher-precedence source holds the same
	// exclusion (same match and container).
	ShadowedBy Origin
	Writable   bool
	Locked     bool
}

// Active reports whether the entry is the one in effect.
func (e ExclusionEntry) Active() bool { return e.ShadowedBy == "" }

// ExclusionStore merges exclusions from the YAML file, the API and the
// dashboard with the same precedence and ownership rules as policies.
type ExclusionStore struct {
	notifier
	log     zerolog.Logger
	sources []ExclusionSource
	lockAPI bool

	mu   sync.Mutex
	snap sync.Map // Origin -> []Exclusion
}

// NewExclusionStore builds a store over sources, at most one per origin.
func NewExclusionStore(log zerolog.Logger, sources ...ExclusionSource) (*ExclusionStore, error) {
	seen := map[Origin]bool{}
	for _, s := range sources {
		if rank(s.Origin()) < 0 || seen[s.Origin()] {
			return nil, fmt.Errorf("bad or duplicate exclusion source %q", s.Origin())
		}
		seen[s.Origin()] = true
	}
	sorted := slices.Clone(sources)
	sort.Slice(sorted, func(i, j int) bool { return rank(sorted[i].Origin()) < rank(sorted[j].Origin()) })
	return &ExclusionStore{log: log, sources: sorted}, nil
}

// LockAPI makes API-owned exclusions read-only in the dashboard.
func (s *ExclusionStore) LockAPI(on bool) { s.lockAPI = on }

// Start registers watchers and loads every source; a load error is fatal.
func (s *ExclusionStore) Start(ctx context.Context) error {
	for _, src := range s.sources {
		if err := src.Watch(ctx, func() { s.refresh(ctx, src) }); err != nil {
			return fmt.Errorf("watch %s exclusions: %w", src.Origin(), err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, src := range s.sources {
		if err := s.reloadLocked(ctx, src); err != nil {
			return fmt.Errorf("load %s exclusions: %w", src.Origin(), err)
		}
	}
	return nil
}

// Entries returns every exclusion of every source, the one in effect first.
func (s *ExclusionStore) Entries() []ExclusionEntry {
	var out []ExclusionEntry
	winner := map[string]Origin{}
	for _, src := range s.sources {
		_, writable := src.(ExclusionWriter)
		for _, e := range s.list(src.Origin()) {
			id := e.ID()
			r, _ := e.Rule()
			en := ExclusionEntry{Exclusion: e, ID: id, Kind: r.Kind, Writable: writable,
				Locked: e.Origin == OriginAPI && s.lockAPI}
			if w, ok := winner[id]; ok {
				en.ShadowedBy = w
			} else {
				winner[id] = e.Origin
			}
			out = append(out, en)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Container != out[j].Container {
			return out[i].Container < out[j].Container
		}
		return out[i].Match < out[j].Match
	})
	return out
}

// Rules returns the exclusions in effect, compiled.
func (s *ExclusionStore) Rules() []exclude.Rule {
	var out []exclude.Rule
	for _, e := range s.Entries() {
		if r, err := e.Rule(); err == nil && e.Active() {
			out = append(out, r)
		}
	}
	return out
}

// Get returns the entry in effect with id.
func (s *ExclusionStore) Get(id string) (ExclusionEntry, bool) {
	for _, e := range s.Entries() {
		if e.ID == id && e.Active() {
			return e, true
		}
	}
	return ExclusionEntry{}, false
}

// Writable reports whether origin has a writable exclusion source.
func (s *ExclusionStore) Writable(origin Origin) bool {
	_, err := s.writer(origin)
	return err == nil
}

// CanEdit is Store.CanEdit for exclusions.
func (s *ExclusionStore) CanEdit(actor, owner Origin) bool {
	return s.Writable(actor) && canEdit(actor, owner, s.lockAPI)
}

// Create adds an exclusion owned by actor. It must not exist in any source.
func (s *ExclusionStore) Create(ctx context.Context, actor Origin, e Exclusion) (Exclusion, error) {
	return s.put(ctx, actor, "", e)
}

// Update replaces the exclusion id, which actor must be able to edit. Like
// a policy, it is stored in the higher-precedence of actor and owner. A new
// match or container gives it a new ID.
func (s *ExclusionStore) Update(ctx context.Context, actor Origin, id string, e Exclusion) (Exclusion, error) {
	return s.put(ctx, actor, id, e)
}

// Delete removes the exclusion id, which actor must be able to edit.
func (s *ExclusionStore) Delete(ctx context.Context, actor Origin, id string) error {
	if _, err := s.writer(actor); err != nil {
		return err
	}
	s.mu.Lock()
	err := s.deleteLocked(ctx, actor, id)
	s.mu.Unlock()
	if err == nil {
		s.notify()
	}
	return err
}

func (s *ExclusionStore) deleteLocked(ctx context.Context, actor Origin, id string) error {
	owner, err := s.editable(actor, id)
	if err != nil {
		return err
	}
	w, err := s.writer(owner)
	if err != nil {
		return err
	}
	if err := w.DeleteExclusion(ctx, id); err != nil {
		return err
	}
	return s.reloadLocked(ctx, w)
}

func (s *ExclusionStore) put(ctx context.Context, actor Origin, id string, e Exclusion) (out Exclusion, err error) {
	if _, err := s.writer(actor); err != nil {
		return e, err
	}
	e, err = e.canonical()
	if err != nil {
		return e, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		if err == nil {
			s.notify()
		}
	}()
	owner := actor
	if id != "" {
		if owner, err = s.editable(actor, id); err != nil {
			return e, err
		}
	}
	if e.ID() != id && s.exists(e.ID()) {
		return e, fmt.Errorf("exclusion %q: %w", e.Match, ErrExists)
	}
	if id == "" && len(s.Rules()) >= exclude.MaxRules {
		return e, fmt.Errorf("%w: too many exclusions (max %d)", ErrInvalid, exclude.MaxRules)
	}
	target := actor
	if rank(owner) < rank(actor) {
		target = owner
	}
	w, err := s.writer(target)
	if err != nil {
		return e, err
	}
	e.Origin, e.Ref = target, ""
	if err := w.PutExclusion(ctx, e); err != nil {
		return e, err
	}
	if err := s.reloadLocked(ctx, w); err != nil {
		return e, err
	}
	if id != "" && (owner != target || e.ID() != id) {
		old, err := s.writer(owner)
		if err == nil {
			err = old.DeleteExclusion(ctx, id)
		}
		if err == nil {
			err = s.reloadLocked(ctx, old)
		}
		if err != nil {
			return e, err
		}
	}
	return e, nil
}

func (s *ExclusionStore) exists(id string) bool {
	for _, src := range s.sources {
		for _, e := range s.list(src.Origin()) {
			if e.ID() == id {
				return true
			}
		}
	}
	return false
}

// editable returns the origin of the highest-precedence copy of id actor
// may edit, or a ReadOnlyError naming the owner, or ErrNotFound.
func (s *ExclusionStore) editable(actor Origin, id string) (Origin, error) {
	var first *Exclusion
	for _, src := range s.sources {
		for _, e := range s.list(src.Origin()) {
			if e.ID() != id {
				continue
			}
			if s.CanEdit(actor, e.Origin) {
				return e.Origin, nil
			}
			if first == nil {
				first = &e
			}
		}
	}
	if first != nil {
		return "", &ReadOnlyError{Name: first.Match, Owner: first.Origin, Ref: first.Ref,
			Locked: first.Origin == OriginAPI && s.lockAPI}
	}
	return "", fmt.Errorf("exclusion %s: %w", id, ErrNotFound)
}

func (s *ExclusionStore) writer(origin Origin) (ExclusionWriter, error) {
	for _, src := range s.sources {
		if w, ok := src.(ExclusionWriter); ok && src.Origin() == origin {
			return w, nil
		}
	}
	return nil, fmt.Errorf("%s: %w", origin, ErrNoWriter)
}

func (s *ExclusionStore) list(origin Origin) []Exclusion {
	v, _ := s.snap.Load(origin)
	l, _ := v.([]Exclusion)
	return l
}

func (s *ExclusionStore) refresh(ctx context.Context, src ExclusionSource) {
	s.mu.Lock()
	err := s.reloadLocked(ctx, src)
	s.mu.Unlock()
	if err != nil {
		s.log.Error().Err(err).Str("origin", string(src.Origin())).
			Msg("exclusion source reload failed; keeping previous exclusions")
		return
	}
	s.notify()
}

// reloadLocked replaces one source's snapshot, all or nothing.
func (s *ExclusionStore) reloadLocked(ctx context.Context, src ExclusionSource) error {
	list, err := src.LoadExclusions(ctx)
	if err != nil {
		return err
	}
	if len(list) > exclude.MaxRules {
		return fmt.Errorf("too many exclusions: %d (max %d)", len(list), exclude.MaxRules)
	}
	out := make([]Exclusion, 0, len(list))
	seen := map[string]bool{}
	for _, e := range list {
		e, err := e.canonical()
		if err != nil {
			return err
		}
		e.Origin = src.Origin()
		if seen[e.ID()] {
			return fmt.Errorf("exclusion %q listed twice", e.Match)
		}
		seen[e.ID()] = true
		out = append(out, e)
	}
	ids := map[string]bool{}
	for _, other := range s.sources {
		list := s.list(other.Origin())
		if other.Origin() == src.Origin() {
			list = out
		}
		for _, e := range list {
			ids[e.ID()] = true
		}
	}
	if len(ids) > exclude.MaxRules {
		return fmt.Errorf("too many exclusions in all sources together: %d (max %d)", len(ids), exclude.MaxRules)
	}
	s.snap.Store(src.Origin(), out)
	return nil
}

// notifier fans out "may have changed" signals; notifications coalesce.
type notifier struct {
	subsMu sync.Mutex
	subs   []chan struct{}
}

// Subscribe returns a channel that receives a value after a change.
func (n *notifier) Subscribe() <-chan struct{} {
	ch := make(chan struct{}, 1)
	n.subsMu.Lock()
	n.subs = append(n.subs, ch)
	n.subsMu.Unlock()
	return ch
}

// Unsubscribe stops notifications on a channel from Subscribe.
func (n *notifier) Unsubscribe(ch <-chan struct{}) {
	n.subsMu.Lock()
	defer n.subsMu.Unlock()
	n.subs = slices.DeleteFunc(n.subs, func(c chan struct{}) bool { return c == ch })
}

func (n *notifier) notify() {
	n.subsMu.Lock()
	defer n.subsMu.Unlock()
	for _, ch := range n.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// canEdit: besides its own objects, the dashboard may edit API objects
// (unless locked) and the API may adopt dashboard objects.
func canEdit(actor, owner Origin, lockAPI bool) bool {
	switch {
	case actor == owner:
		return true
	case actor == OriginAPI && owner == OriginUI:
		return true
	case actor == OriginUI && owner == OriginAPI:
		return !lockAPI
	}
	return false
}

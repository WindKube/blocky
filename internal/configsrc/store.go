package configsrc

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/rs/zerolog"
)

// Errors returned by Store mutations.
var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrInvalid  = errors.New("invalid object")
	ErrNoWriter = errors.New("origin is not writable")
)

// ReadOnlyError is returned when an actor tries to create, change or delete
// an object owned by another source.
type ReadOnlyError struct {
	Name  string
	Owner Origin
	Ref   string
	// Locked is set when the owner is the API and API objects are locked.
	Locked bool
}

func (e *ReadOnlyError) Error() string {
	if e.Locked {
		return fmt.Sprintf("%q is managed through the API (infrastructure as code) and locked here", e.Name)
	}
	return fmt.Sprintf("%q is defined by %s (%s) and is read-only here", e.Name, e.Owner, e.Ref)
}

// Entry is an object as seen in the merged view.
type Entry struct {
	Object
	// ShadowedBy is set when a higher-precedence source defines the same
	// name; the entry is then not in effect.
	ShadowedBy Origin `json:"shadowed_by,omitempty"`
	// Writable reports whether the entry's own source accepts changes.
	Writable bool `json:"writable"`
	// Locked reports that only the owning source may change the entry.
	Locked bool `json:"locked,omitempty"`
}

// Active reports whether the entry is the effective definition for its name.
func (e Entry) Active() bool { return e.ShadowedBy == "" }

// Store merges sources into the effective configuration. Writes go through
// the Store so ownership is enforced in one place: an actor may only touch
// objects held by the source of its own origin.
type Store struct {
	log      zerolog.Logger
	maxRules int
	sources  []Source
	lockAPI  bool

	mu   sync.Mutex // serializes loads and writes
	snap sync.Map   // Origin -> []Object

	subsMu sync.Mutex
	subs   []chan struct{}
}

// NewStore builds a Store over sources, at most one per origin.
func NewStore(log zerolog.Logger, maxRules int, sources ...Source) (*Store, error) {
	seen := map[Origin]bool{}
	for _, s := range sources {
		if rank(s.Origin()) < 0 {
			return nil, fmt.Errorf("unknown origin %q", s.Origin())
		}
		if seen[s.Origin()] {
			return nil, fmt.Errorf("duplicate source for origin %q", s.Origin())
		}
		seen[s.Origin()] = true
	}
	sorted := append([]Source(nil), sources...)
	sort.Slice(sorted, func(i, j int) bool { return rank(sorted[i].Origin()) < rank(sorted[j].Origin()) })
	return &Store{log: log, maxRules: maxRules, sources: sorted}, nil
}

// Start registers watchers and performs the initial load of every source.
// A source that fails to load at startup is a fatal error.
func (s *Store) Start(ctx context.Context) error {
	for _, src := range s.sources {
		if err := src.Watch(ctx, func() { s.refresh(ctx, src) }); err != nil {
			return fmt.Errorf("watch %s: %w", src.Origin(), err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, src := range s.sources {
		if err := s.reloadLocked(ctx, src); err != nil {
			return fmt.Errorf("load %s: %w", src.Origin(), err)
		}
	}
	return nil
}

// Subscribe returns a channel that receives a value after the effective
// configuration may have changed. Notifications coalesce.
func (s *Store) Subscribe() <-chan struct{} {
	ch := make(chan struct{}, 1)
	s.subsMu.Lock()
	s.subs = append(s.subs, ch)
	s.subsMu.Unlock()
	return ch
}

// Resolve returns the effective object for a container name: the valid
// object from the highest-precedence source. An invalid object (only Docker
// labels can hold one) never hides a valid lower-precedence one; it is
// returned only when no source has a valid definition.
func (s *Store) Resolve(name string) (Object, bool) {
	var fallback Object
	found := false
	for _, src := range s.sources {
		for _, o := range s.objects(src.Origin()) {
			if o.Name != name {
				continue
			}
			if o.Error == "" {
				return o, true
			}
			if !found {
				fallback, found = o, true
			}
		}
	}
	return fallback, found
}

// Entries returns every object of every source, sorted by name and then by
// precedence, with shadowing and writability resolved.
func (s *Store) Entries() []Entry {
	var out []Entry
	winner := map[string]Origin{}
	for _, src := range s.sources {
		_, writable := src.(Writer)
		for _, o := range s.objects(src.Origin()) {
			w, ok := winner[o.Name]
			if !ok {
				eff, _ := s.Resolve(o.Name)
				w, winner[o.Name] = eff.Origin, eff.Origin
			}
			e := Entry{Object: o, Writable: writable, Locked: o.Origin == OriginAPI && s.lockAPI}
			if w != o.Origin {
				e.ShadowedBy = w
			}
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Writable reports whether the store has a writable source for origin.
func (s *Store) Writable(origin Origin) bool {
	_, err := s.writer(origin)
	return err == nil
}

// LockAPI makes API-owned objects read-only for every other actor, so they
// can only be changed by infrastructure as code. Call it before Start.
func (s *Store) LockAPI(on bool) { s.lockAPI = on }

// CanEdit reports whether actor may change or delete objects owned by owner.
// Besides its own objects, the dashboard may edit API objects (unless
// locked) and the API may adopt dashboard objects.
func (s *Store) CanEdit(actor, owner Origin) bool {
	if !s.Writable(actor) {
		return false
	}
	switch {
	case actor == owner:
		return true
	case actor == OriginAPI && owner == OriginUI:
		return true
	case actor == OriginUI && owner == OriginAPI:
		return !s.lockAPI
	}
	return false
}

// Create adds a new object owned by actor. The name must not be defined by
// any source yet, so a new object never silently shadows or is shadowed.
func (s *Store) Create(ctx context.Context, actor Origin, o Object) error {
	_, err := s.put(ctx, actor, o, true, false)
	return err
}

// Update replaces an object actor may edit. The result is stored in the
// higher-precedence of the actor's and the owner's source: a dashboard edit
// of an API object stays an API object, an API update of a dashboard object
// moves it to the API.
func (s *Store) Update(ctx context.Context, actor Origin, o Object) error {
	_, err := s.put(ctx, actor, o, false, true)
	return err
}

// Upsert updates the object actor may edit or creates it, reporting whether
// it was created.
func (s *Store) Upsert(ctx context.Context, actor Origin, o Object) (bool, error) {
	return s.put(ctx, actor, o, true, true)
}

// Delete removes an object actor may edit.
func (s *Store) Delete(ctx context.Context, actor Origin, name string) error {
	if _, err := s.writer(actor); err != nil {
		return err
	}
	s.mu.Lock()
	owner, err := s.editable(actor, name)
	var w Writer
	if err == nil {
		w, err = s.writer(owner)
	}
	if err == nil {
		err = w.Delete(ctx, name)
	}
	if err == nil {
		err = s.reloadLocked(ctx, w)
	}
	s.mu.Unlock()
	if err == nil {
		s.notify()
	}
	return err
}

func (s *Store) put(ctx context.Context, actor Origin, o Object, create, update bool) (created bool, err error) {
	if _, err := s.writer(actor); err != nil {
		return false, err
	}
	o.Name = strings.TrimSpace(o.Name)
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		if err == nil {
			s.notify()
		}
	}()
	owner, err := s.editable(actor, o.Name)
	switch {
	case err == nil && !update:
		return false, fmt.Errorf("%q: %w", o.Name, ErrExists)
	case errors.Is(err, ErrNotFound) && create:
		owner, created = actor, true
	case err != nil:
		return false, err
	}
	target := actor
	if rank(owner) < rank(actor) {
		target = owner
	}
	if o, err = s.prepare(target, o); err != nil {
		return false, err
	}
	w, err := s.writer(target)
	if err != nil {
		return false, err
	}
	if err := w.Put(ctx, o); err != nil {
		return false, err
	}
	if err := s.reloadLocked(ctx, w); err != nil {
		return false, err
	}
	if owner == target {
		return created, nil
	}
	// The object moved to a higher source, which now shadows the old copy;
	// remove it so it does not reappear if the new one is deleted.
	old, err := s.writer(owner)
	if err == nil {
		err = old.Delete(ctx, o.Name)
	}
	if err == nil {
		err = s.reloadLocked(ctx, old)
	}
	return false, err
}

// editable returns the origin of the highest-precedence object named name
// that actor may edit. Otherwise it returns a ReadOnlyError naming the
// effective owner, or ErrNotFound.
func (s *Store) editable(actor Origin, name string) (Origin, error) {
	for _, src := range s.sources {
		for _, o := range s.objects(src.Origin()) {
			if o.Name == name && s.CanEdit(actor, o.Origin) {
				return o.Origin, nil
			}
		}
	}
	if owner, ok := s.Resolve(name); ok {
		return "", &ReadOnlyError{Name: name, Owner: owner.Origin, Ref: owner.Ref,
			Locked: owner.Origin == OriginAPI && s.lockAPI}
	}
	return "", fmt.Errorf("%q: %w", name, ErrNotFound)
}

func (s *Store) prepare(actor Origin, o Object) (Object, error) {
	o.Name = strings.TrimSpace(o.Name)
	if !ValidName(o.Name) {
		return o, fmt.Errorf("%w: container name %q", ErrInvalid, o.Name)
	}
	o.Origin, o.Ref, o.Error = actor, "", ""
	if err := s.check(o); err != nil {
		return o, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return o, nil
}

// check validates an object against what the datapath can enforce. Docker
// labels keep their historical behaviour and still accept wildcard entries.
func (s *Store) check(o Object) error {
	p, err := o.Policy(s.maxRules)
	if err != nil {
		return err
	}
	if len(p.Suffix) > 0 && o.Origin != OriginDocker {
		return errors.New("wildcard entries (*.example.com) are not enforced by the datapath yet; list exact names")
	}
	return nil
}

func (s *Store) writer(origin Origin) (Writer, error) {
	for _, src := range s.sources {
		if src.Origin() == origin {
			if w, ok := src.(Writer); ok {
				return w, nil
			}
		}
	}
	return nil, fmt.Errorf("%s: %w", origin, ErrNoWriter)
}

func (s *Store) objects(origin Origin) []Object {
	v, _ := s.snap.Load(origin)
	objs, _ := v.([]Object)
	return objs
}

func (s *Store) refresh(ctx context.Context, src Source) {
	s.mu.Lock()
	err := s.reloadLocked(ctx, src)
	s.mu.Unlock()
	if err != nil {
		s.log.Error().Err(err).Str("origin", string(src.Origin())).
			Msg("config source reload failed; keeping previous objects")
		return
	}
	s.notify()
}

// reloadLocked replaces the snapshot of one source. Every source except
// Docker labels is all-or-nothing: one invalid or duplicate object rejects
// the reload and the previous objects stay in force, so a bad edit never
// loosens enforcement. Docker labels are per container, as before: an
// invalid one is kept with Error set and the reconciler skips it.
func (s *Store) reloadLocked(ctx context.Context, src Source) error {
	objs, err := src.Load(ctx)
	if err != nil {
		return err
	}
	out := make([]Object, 0, len(objs))
	seen := map[string]bool{}
	for _, o := range objs {
		o.Origin = src.Origin()
		if seen[o.Name] {
			if o.Origin == OriginDocker {
				continue
			}
			return fmt.Errorf("%q defined twice", o.Name)
		}
		seen[o.Name] = true
		if err := s.check(o); err != nil {
			if o.Origin != OriginDocker {
				return fmt.Errorf("%q: %w", o.Name, err)
			}
			o.Error = err.Error()
		}
		if o.Origin != OriginDocker && !ValidName(o.Name) {
			return fmt.Errorf("invalid container name %q", o.Name)
		}
		out = append(out, o)
	}
	s.snap.Store(src.Origin(), out)
	return nil
}

func (s *Store) notify() {
	s.subsMu.Lock()
	defer s.subsMu.Unlock()
	for _, ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

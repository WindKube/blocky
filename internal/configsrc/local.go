package configsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// Local is a writable source persisted as a JSON file that only blocky
// writes. The dashboard uses it with OriginUI; the REST API can reuse it
// with OriginAPI.
type Local struct {
	origin Origin
	path   string
	mu     sync.Mutex
}

// NewLocal returns a writable source for origin stored at path.
func NewLocal(origin Origin, path string) *Local {
	return &Local{origin: origin, path: path}
}

// Origin implements Source.
func (l *Local) Origin() Origin { return l.origin }

// Load implements Source. A missing file is an empty source.
func (l *Local) Load(context.Context) ([]Object, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.read()
}

// Watch implements Source. Only Put/Delete change the file.
func (l *Local) Watch(context.Context, func()) error { return nil }

// Put implements Writer, inserting or replacing o by name.
func (l *Local) Put(_ context.Context, o Object) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	objs, err := l.read()
	if err != nil {
		return err
	}
	o.Origin, o.Ref, o.Error = l.origin, "", ""
	replaced := false
	for i := range objs {
		if objs[i].Name == o.Name {
			objs[i], replaced = o, true
		}
	}
	if !replaced {
		objs = append(objs, o)
	}
	return l.write(objs)
}

// Delete implements Writer.
func (l *Local) Delete(_ context.Context, name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	objs, err := l.read()
	if err != nil {
		return err
	}
	out := objs[:0]
	for _, o := range objs {
		if o.Name != name {
			out = append(out, o)
		}
	}
	return l.write(out)
}

func (l *Local) read() ([]Object, error) {
	b, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", l.path, err)
	}
	var objs []Object
	if err := json.Unmarshal(b, &objs); err != nil {
		return nil, fmt.Errorf("parse %s: %w", l.path, err)
	}
	for i := range objs {
		objs[i].Origin, objs[i].Ref = l.origin, l.path
	}
	return objs, nil
}

func (l *Local) write(objs []Object) error {
	sort.Slice(objs, func(i, j int) bool { return objs[i].Name < objs[j].Name })
	for i := range objs {
		objs[i].Ref = ""
	}
	b, err := json.MarshalIndent(objs, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), filepath.Base(l.path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", l.path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", l.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", l.path, err)
	}
	return os.Rename(tmp.Name(), l.path)
}

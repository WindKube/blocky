package configsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// Local is a writable source persisted as a JSON file that only blocky
// writes. The dashboard uses it with OriginUI; the REST API can reuse it
// with OriginAPI.
type Local struct {
	origin Origin
	file   jsonList[Object]
}

// NewLocal returns a writable source for origin stored at path.
func NewLocal(origin Origin, path string) *Local {
	return &Local{origin: origin, file: jsonList[Object]{path: path}}
}

// Origin implements Source.
func (l *Local) Origin() Origin { return l.origin }

// Load implements Source. A missing file is an empty source.
func (l *Local) Load(context.Context) ([]Object, error) {
	objs, err := l.file.load()
	for i := range objs {
		objs[i].Origin, objs[i].Ref = l.origin, l.file.path
	}
	return objs, err
}

// Watch implements Source. Only Put/Delete change the file.
func (l *Local) Watch(context.Context, func()) error { return nil }

// Put implements Writer, inserting or replacing o by name.
func (l *Local) Put(_ context.Context, o Object) error {
	o.Origin, o.Ref, o.Error = l.origin, "", ""
	return l.file.update(func(objs []Object) []Object {
		objs = slices.DeleteFunc(objs, func(x Object) bool { return x.Name == o.Name })
		objs = append(objs, o)
		slices.SortFunc(objs, func(a, b Object) int { return strings.Compare(a.Name, b.Name) })
		return objs
	})
}

// Delete implements Writer.
func (l *Local) Delete(_ context.Context, name string) error {
	return l.file.update(func(objs []Object) []Object {
		return slices.DeleteFunc(objs, func(o Object) bool { return o.Name == name })
	})
}

// jsonList is a JSON array in a file only blocky writes, replaced atomically.
type jsonList[T any] struct {
	path string
	mu   sync.Mutex
}

func (f *jsonList[T]) load() ([]T, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.read()
}

func (f *jsonList[T]) update(fn func([]T) []T) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	items, err := f.read()
	if err != nil {
		return err
	}
	return f.write(fn(items))
}

func (f *jsonList[T]) read() ([]T, error) {
	b, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", f.path, err)
	}
	var items []T
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("parse %s: %w", f.path, err)
	}
	return items, nil
}

func (f *jsonList[T]) write(items []T) error {
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o750); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.path), filepath.Base(f.path)+".*")
	if err != nil {
		return fmt.Errorf("write %s: %w", f.path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", f.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write %s: %w", f.path, err)
	}
	return os.Rename(tmp.Name(), f.path)
}

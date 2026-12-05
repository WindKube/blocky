package configsrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// File reads objects from a YAML file and polls it for changes. Polling
// (rather than inotify) also catches atomic renames and ConfigMap-style
// symlink swaps.
//
//	containers:
//	  - container: web
//	    allowed-https-domains: [www.google.com, "*.github.com"]
//	    allowed-ports: [53, 443]
type File struct {
	path     string
	interval time.Duration

	mu     sync.Mutex
	last   [32]byte
	loaded bool // a document was accepted before
}

type fileDoc struct {
	// A pointer, to tell a missing or null list from an empty one.
	Containers *[]Object `yaml:"containers"`
	// Settings are daemon settings, read once at startup by package config.
	Settings yaml.Node `yaml:"settings"`
}

// NewFile returns a YAML file source polled every interval.
func NewFile(path string, interval time.Duration) *File {
	return &File{path: path, interval: interval}
}

// Origin implements Source.
func (f *File) Origin() Origin { return OriginFile }

// Path returns the watched file path.
func (f *File) Path() string { return f.path }

// Load implements Source. A read or parse error rejects the whole file.
func (f *File) Load(context.Context) ([]Object, error) {
	b, err := f.read()
	if err != nil {
		return nil, err
	}
	var doc fileDoc
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse %s: %w", f.path, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if doc.Containers == nil {
		// An empty file is what a reader sees between a writer's truncate
		// and its write. Only at startup does it mean "no policies".
		if f.loaded {
			return nil, fmt.Errorf("%s has no containers list (a write in progress?); write `containers: []` to remove every file policy", f.path)
		}
		doc.Containers = &[]Object{}
	}
	f.loaded = true
	objs := *doc.Containers
	for i := range objs {
		objs[i].Origin = OriginFile
		objs[i].Ref = f.path
	}
	return objs, nil
}

// Watch implements Source.
func (f *File) Watch(ctx context.Context, changed func()) error {
	go func() {
		t := time.NewTicker(f.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b, err := os.ReadFile(f.path)
				if err != nil {
					b = []byte("error: " + err.Error())
				}
				f.mu.Lock()
				same := f.last == [32]byte{} || sha256.Sum256(b) == f.last
				f.mu.Unlock()
				if !same {
					changed()
				}
			}
		}
	}()
	return nil
}

func (f *File) read() ([]byte, error) {
	b, err := os.ReadFile(f.path)
	sum := b
	if err != nil {
		sum = []byte("error: " + err.Error())
	}
	f.mu.Lock()
	f.last = sha256.Sum256(sum)
	f.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return b, nil
}

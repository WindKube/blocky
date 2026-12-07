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
type File struct{ poller }

// poller reads and watches one YAML file. Each reader of the file has its
// own, so one noticing a change doesn't hide it from the other.
type poller struct {
	path     string
	interval time.Duration

	mu     sync.Mutex
	last   [32]byte
	loaded bool // a document was accepted before
}

type fileDoc struct {
	// Pointers, to tell a missing or null list from an empty one.
	Containers *[]Object    `yaml:"containers"`
	Exclusions *[]Exclusion `yaml:"exclusions"`
	// Settings are daemon settings, read once at startup by package config.
	Settings yaml.Node `yaml:"settings"`
}

// NewFile returns a YAML file source polled every interval.
func NewFile(path string, interval time.Duration) *File {
	return &File{poller{path: path, interval: interval}}
}

// Origin implements Source.
func (f *File) Origin() Origin { return OriginFile }

// Path returns the watched file path.
func (p *poller) Path() string { return p.path }

// Load implements Source. A read or parse error rejects the whole file.
func (f *File) Load(context.Context) ([]Object, error) {
	doc, err := f.decode()
	if err != nil {
		return nil, err
	}
	var objs []Object
	if doc.Containers != nil {
		objs = *doc.Containers
	}
	for i := range objs {
		objs[i].Origin = OriginFile
		objs[i].Ref = f.path
	}
	return objs, nil
}

// decode reads the file. An empty document is what a reader sees between a
// writer's truncate and its write: only at startup does it mean "nothing".
func (p *poller) decode() (fileDoc, error) {
	var doc fileDoc
	b, err := p.read()
	if err != nil {
		return doc, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return doc, fmt.Errorf("parse %s: %w", p.path, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if doc.Containers == nil && doc.Exclusions == nil && p.loaded {
		return doc, fmt.Errorf("%s has no containers or exclusions list (a write in progress?); write `containers: []` to remove every file policy", p.path)
	}
	p.loaded = true
	return doc, nil
}

// Watch implements Source.
func (p *poller) Watch(ctx context.Context, changed func()) error {
	go func() {
		t := time.NewTicker(p.interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b, err := os.ReadFile(p.path)
				if err != nil {
					b = []byte("error: " + err.Error())
				}
				p.mu.Lock()
				same := p.last == [32]byte{} || sha256.Sum256(b) == p.last
				p.mu.Unlock()
				if !same {
					changed()
				}
			}
		}
	}()
	return nil
}

func (p *poller) read() ([]byte, error) {
	b, err := os.ReadFile(p.path)
	sum := b
	if err != nil {
		sum = []byte("error: " + err.Error())
	}
	p.mu.Lock()
	p.last = sha256.Sum256(sum)
	p.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return b, nil
}

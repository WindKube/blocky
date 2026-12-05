package reconciler

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// StateFile in BLOCKY_DATA_DIR keeps what the reconciler must remember across
// daemon restarts.
const StateFile = "reconciler-state.json"

type state struct {
	// Paused lists containers blocky paused itself; only these are unpaused.
	Paused []string `json:"paused"`
	// Resolvers are the DNS servers first read for each container, kept until
	// it is destroyed: the file inside the container is writable by it.
	Resolvers map[string][]string `json:"resolvers,omitempty"`
}

func loadState(path string) (state, error) {
	var s state
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(data, &s)
}

func saveState(path string, s state) error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reconciler-state-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

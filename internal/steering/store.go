package steering

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/getlantern/geneva-server/internal/netdev"
)

const persistedStateVersion = 3

type persistedState struct {
	Version     int               `json:"version"`
	ActiveNew   uint32            `json:"active_new_generation,omitempty"`
	Previous    uint32            `json:"previous_generation,omitempty"`
	Unsafe      bool              `json:"unsafe"`
	Failure     string            `json:"integrity_failure,omitempty"`
	Offloads    *netdev.Original  `json:"offload_original,omitempty"`
	Generations []generationState `json:"generations"`
}

// stateStore handles atomic, crash-durable JSON persistence and quarantine
// of the controller's generation state.
type stateStore struct {
	path     string
	maxGens  int
	syncFile func(*os.File) error
	syncDir  func(string) error
}

func (s stateStore) maxBytes() int64 {
	// Account for worst-case JSON string escaping (\u00XX = 6x) of a 256 KiB
	// payload plus per-generation metadata and top-level envelope overhead.
	return int64(s.maxGens)*(6*maxGenerationArtifact+4096) + 4096
}

func (s stateStore) load() (*persistedState, error) {
	if s.path == "" {
		return nil, nil
	}
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &operationalError{err: err}
	}
	defer func() { _ = f.Close() }()

	limit := s.maxBytes()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, &operationalError{err: fmt.Errorf("read adapter state: %w", err)}
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("adapter state exceeds %d-byte limit", limit)
	}
	var st persistedState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&st); err != nil {
		return nil, fmt.Errorf("decode adapter state: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("trailing JSON value")
		}
		return nil, fmt.Errorf("decode adapter state: %w", err)
	}
	if st.Version != persistedStateVersion {
		return nil, fmt.Errorf("unsupported adapter state version %d", st.Version)
	}
	return &st, nil
}

func (s stateStore) save(st persistedState) error {
	if s.path == "" {
		return nil
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if int64(len(b)) > s.maxBytes() {
		return fmt.Errorf("serialized adapter state (%d bytes) exceeds %d-byte limit", len(b), s.maxBytes())
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create adapter state directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".adapter-state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		_ = tmp.Close()
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	syncFile := s.syncFile
	if syncFile == nil {
		syncFile = func(file *os.File) error { return file.Sync() }
	}
	if err := syncFile(tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, s.path); err != nil {
		return err
	}
	syncDir := s.syncDir
	if syncDir == nil {
		syncDir = fsyncDirectory
	}
	if err := syncDir(dir); err != nil {
		// Rename already happened; do not remove the live file.
		ok = true
		return fmt.Errorf("sync adapter state directory after rename: %w", err)
	}
	ok = true
	return nil
}

func (s stateStore) quarantine() (string, error) {
	if s.path == "" {
		return "", errors.New("adapter state path is empty")
	}
	dir := filepath.Dir(s.path)
	var dest string
	for attempt := 0; attempt < 100; attempt++ {
		dest = fmt.Sprintf("%s.quarantine-%d-%d", s.path, time.Now().UnixNano(), attempt)
		if _, err := os.Lstat(dest); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		dest = ""
	}
	if dest == "" {
		return "", errors.New("could not allocate a unique quarantine path")
	}
	if err := os.Rename(s.path, dest); err != nil {
		return "", err
	}
	syncDir := s.syncDir
	if syncDir == nil {
		syncDir = fsyncDirectory
	}
	if err := syncDir(dir); err != nil {
		return "", fmt.Errorf("sync quarantine rename: %w", err)
	}
	return dest, nil
}

func fsyncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

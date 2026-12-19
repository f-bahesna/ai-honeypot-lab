// Package detection finds file changes by comparing the current state of one
// directory with a trusted baseline (file integrity monitoring, FIM).
//
// WHAT: state = for each regular file, its SHA-256 hash, size and mode.
// WHY:  attackers who get in usually change files (web shells, SSH keys,
// cron jobs, configs). A hash changes when even one byte changes.
// HOW:  Scan the directory, Diff it against the previous state, report each
// difference. The baseline is the first "previous state" and the trust anchor.
//
// Scope is enforced with os.Root: every open goes through the watched
// directory handle, so a symlink or "../" cannot make the scanner read
// files outside it.
package detection

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// MaxFiles caps one scan so a directory flooded with files cannot exhaust
// memory or produce millions of events.
var MaxFiles = 10_000 // a var only so tests can lower it

// ErrTooManyFiles is returned when a scan finds more than MaxFiles files.
var ErrTooManyFiles = errors.New("too many files in watched directory")

// FileState is everything we remember about one file.
type FileState struct {
	SHA256 string      `json:"sha256"`
	Size   int64       `json:"size"`
	Mode   fs.FileMode `json:"mode"`
}

// Snapshot maps a slash-separated path, relative to the watched directory,
// to its state.
type Snapshot map[string]FileState

// Scan hashes every regular file under dir. Symlinks, devices and other
// special files are skipped: following them could leave the watched scope.
func Scan(dir string) (Snapshot, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	snap := Snapshot{}
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil // removed while we walked; the next scan sees it
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(snap) >= MaxFiles {
			return ErrTooManyFiles
		}
		st, err := hashFile(root, path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		snap[path] = st
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func hashFile(root *os.Root, path string) (FileState, error) {
	f, err := root.Open(path)
	if err != nil {
		return FileState{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return FileState{}, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return FileState{}, err
	}
	return FileState{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n, Mode: info.Mode().Perm()}, nil
}

// SaveBaseline writes snap as JSON. It writes a temp file and renames it, so
// a crash never leaves a half-written baseline. The file is private (0600).
func SaveBaseline(path string, snap Snapshot) error {
	b, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".baseline-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// LoadBaseline reads a baseline written by SaveBaseline.
func LoadBaseline(path string) (Snapshot, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	snap := Snapshot{}
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	return snap, nil
}

// Kind is the type of a change.
type Kind string

const (
	Created  Kind = "created"
	Modified Kind = "modified"
	Deleted  Kind = "deleted"
)

// Change is one difference between two snapshots.
type Change struct {
	Kind   Kind
	Path   string
	Before *FileState // nil for Created
	After  *FileState // nil for Deleted
}

// Diff returns what changed from before to after, sorted by path.
// A file counts as modified when its content or its permissions changed.
func Diff(before, after Snapshot) []Change {
	var out []Change
	for p, a := range after {
		a := a
		b, ok := before[p]
		switch {
		case !ok:
			out = append(out, Change{Kind: Created, Path: p, After: &a})
		case b != a:
			out = append(out, Change{Kind: Modified, Path: p, Before: &b, After: &a})
		}
	}
	for p, b := range before {
		b := b
		if _, ok := after[p]; !ok {
			out = append(out, Change{Kind: Deleted, Path: p, Before: &b})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

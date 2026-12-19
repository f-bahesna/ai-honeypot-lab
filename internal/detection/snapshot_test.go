package detection

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func write(t *testing.T, dir, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // WriteFile keeps the old mode of an existing file
		t.Fatal(err)
	}
}

func TestScan_HashesRegularFilesRecursively(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "config.yml", "test", 0o600)
	write(t, dir, "sub/app.txt", "hello", 0o644)
	snap, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := Snapshot{
		// sha256("test") and sha256("hello"), well-known values
		"config.yml":  {SHA256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", Size: 4, Mode: 0o600},
		"sub/app.txt": {SHA256: "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", Size: 5, Mode: 0o644},
	}
	if !reflect.DeepEqual(snap, want) {
		t.Fatalf("got %+v", snap)
	}
}

// Security boundary: a symlink pointing outside the watched directory is
// never followed, so host files are never read.
func TestScan_DoesNotFollowSymlinksOutOfScope(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "secret.txt", "host secret", 0o600)
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	snap, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap) != 0 {
		t.Fatalf("symlinks must be skipped, got %v", snap)
	}
}

func TestScan_Errors(t *testing.T) {
	if _, err := Scan(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing dir: want error")
	}

	dir := t.TempDir()
	write(t, dir, "locked.txt", "x", 0o000)
	if os.Geteuid() != 0 { // root can read 0000 files
		if _, err := Scan(dir); err == nil {
			t.Error("unreadable file: want error")
		}
	}

	old := MaxFiles
	MaxFiles = 2
	defer func() { MaxFiles = old }()
	dir = t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		write(t, dir, n, n, 0o600)
	}
	if _, err := Scan(dir); !errors.Is(err, ErrTooManyFiles) {
		t.Errorf("want ErrTooManyFiles, got %v", err)
	}
}

func TestDiff(t *testing.T) {
	a := FileState{SHA256: "aa", Size: 1, Mode: 0o644}
	b := FileState{SHA256: "bb", Size: 1, Mode: 0o644}
	ax := FileState{SHA256: "aa", Size: 1, Mode: 0o755}
	before := Snapshot{"same": a, "edited": a, "chmod": a, "gone": a}
	after := Snapshot{"same": a, "edited": b, "chmod": ax, "new": b}

	got := Diff(before, after)
	want := []Change{
		{Kind: Modified, Path: "chmod", Before: &a, After: &ax},
		{Kind: Modified, Path: "edited", Before: &a, After: &b},
		{Kind: Deleted, Path: "gone", Before: &a},
		{Kind: Created, Path: "new", After: &b},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if len(Diff(before, before)) != 0 {
		t.Error("no change must give empty diff")
	}
}

func TestBaseline_SaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	snap := Snapshot{"a.txt": {SHA256: "aa", Size: 2, Mode: 0o644}}
	if err := SaveBaseline(path, snap); err != nil {
		t.Fatal(err)
	}
	got, err := LoadBaseline(path)
	if err != nil || !reflect.DeepEqual(got, snap) {
		t.Fatalf("got %v err %v", got, err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", fi.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temp file left behind: %v", entries)
	}
}

func TestBaseline_Errors(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadBaseline(filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("want ErrNotExist, got %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte("{not json"), 0o600)
	if _, err := LoadBaseline(bad); err == nil {
		t.Error("corrupt baseline: want error")
	}
	if err := SaveBaseline(filepath.Join(dir, "no", "such", "dir.json"), Snapshot{}); err == nil {
		t.Error("missing parent dir: want error")
	}
	if err := SaveBaseline(filepath.Join(dir, "target"), Snapshot{}); err != nil {
		t.Fatal(err)
	}
	// Rename onto a non-empty directory fails.
	_ = os.MkdirAll(filepath.Join(dir, "isdir", "x"), 0o700)
	if err := SaveBaseline(filepath.Join(dir, "isdir"), Snapshot{}); err == nil {
		t.Error("rename onto dir: want error")
	}
}

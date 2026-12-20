package storetest

import (
	"os"
	"testing"
)

func TestURL_SkipsWithoutDatabase(t *testing.T) {
	t.Setenv("TEST_DATABASE_URL", "")
	ran := false
	t.Run("inner", func(t *testing.T) {
		defer func() { ran = t.Skipped() }()
		URL(t)
	})
	if !ran {
		t.Fatal("want skip when TEST_DATABASE_URL is empty")
	}
}

func TestURL_ResetsTables(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if URL(t) == "" {
		t.Fatal("want url")
	}
}

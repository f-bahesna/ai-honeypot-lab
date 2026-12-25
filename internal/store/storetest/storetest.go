// Package storetest gives tests an empty lab test database.
package storetest

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// URL returns TEST_DATABASE_URL after dropping every lab table in it, so the
// caller starts from an empty database and Open runs all migrations.
// It skips the test when TEST_DATABASE_URL is not set (make test), and fails
// it when the variable is set but the database cannot be reached.
func URL(t testing.TB) string {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set; run: make test-db")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatalf("test database: %v (start it with: make db-start)", err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `DROP TABLE IF EXISTS events, agents, incidents, schema_migrations`); err != nil {
		t.Fatalf("reset test database: %v", err)
	}
	return url
}

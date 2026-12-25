package database

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// TestSQLitePoolAppliesPragmasToEveryConnection verifies DSN PRAGMAs reach every
// pooled connection. cache_size/temp_store are reapplied on connect; mmap_size
// stays once-only in openDB (3x-ui #7697).
func TestSQLitePoolAppliesPragmasToEveryConnection(t *testing.T) {
	t.Setenv("XUI_DB_CACHE_MB", "16")
	t.Setenv("XUI_DB_MMAP_MB", "64")
	dbPath := filepath.Join(t.TempDir(), "pool-pragmas.db")
	if err := InitDB(dbPath); err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { _ = CloseDB() })

	sqlDB, err := GetDB().DB()
	if err != nil {
		t.Fatalf("sqlDB: %v", err)
	}

	// Hold 3 distinct pooled connections open simultaneously so database/sql
	// must dial fresh connections beyond the initial one.
	ctx := context.Background()
	conns := make([]*sql.Conn, 3)
	for i := range conns {
		c, err := sqlDB.Conn(ctx)
		if err != nil {
			t.Fatalf("acquire conn %d: %v", i, err)
		}
		conns[i] = c
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	for i, c := range conns {
		var busyTimeout int
		if err := c.QueryRowContext(ctx, "PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
			t.Fatalf("conn %d PRAGMA busy_timeout: %v", i, err)
		}
		if busyTimeout != 10000 {
			t.Errorf("conn %d busy_timeout = %d, want 10000", i, busyTimeout)
		}
	}

	var cacheSize int
	if err := sqlDB.QueryRowContext(ctx, "PRAGMA cache_size;").Scan(&cacheSize); err != nil {
		t.Fatalf("PRAGMA cache_size: %v", err)
	}
	if cacheSize != -16*1024 {
		t.Errorf("cache_size = %d, want %d", cacheSize, -16*1024)
	}

	// Release checked-out connections before cleanup closes the DB.
	for i, c := range conns {
		_ = c.Close()
		conns[i] = nil
	}
}

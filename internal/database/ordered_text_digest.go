package database

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strconv"

	"github.com/mattn/go-sqlite3"
)

const panelSQLiteDriver = "sqlite3-xui"

func init() {
	sql.Register(panelSQLiteDriver, &sqlite3.SQLiteDriver{ConnectHook: func(conn *sqlite3.SQLiteConn) error {
		if err := conn.RegisterAggregator("xui_ordered_text_digest", NewOrderedTextDigest, true); err != nil {
			return err
		}
		// cache_size and temp_store are per-connection. mmap_size stays once-only
		// in openDB so pooled connections do not each map the whole database (#7697).
		for _, pragma := range []string{
			fmt.Sprintf("PRAGMA cache_size=-%d", envInt("XUI_DB_CACHE_MB", 32)*1024),
			"PRAGMA temp_store=MEMORY",
		} {
			if _, err := conn.Exec(pragma, nil); err != nil {
				return err
			}
		}
		return nil
	}})
}

// OrderedTextDigest hashes a sequence with byte lengths framing each value.
type OrderedTextDigest struct {
	sum hash.Hash
}

func NewOrderedTextDigest() *OrderedTextDigest {
	return &OrderedTextDigest{sum: sha256.New()}
}

func (d *OrderedTextDigest) Step(value string) {
	var buf [21]byte
	header := append(strconv.AppendInt(buf[:0], int64(len(value)), 10), ':')
	_, _ = d.sum.Write(header)
	_, _ = io.WriteString(d.sum, value)
}

func (d *OrderedTextDigest) Done() string {
	return hex.EncodeToString(d.sum.Sum(nil))
}

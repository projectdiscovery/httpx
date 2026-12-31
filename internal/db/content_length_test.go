package db

import (
	"context"
	"database/sql"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A server can announce a Content-Length above 2 GiB (an ISO or a backup), and
// httpx reports it as is. A 32-bit column rejects that value, and the one row
// fails the whole batch it was inserted with.
func TestSQLWritersStoreContentLengthAsBigint(t *testing.T) {
	writers := map[string]struct {
		newWriter func(*Config, *sql.DB) Database
		oldType   string // type of a content_length column made by an older httpx
		widen     *regexp.Regexp
	}{
		"postgres": {
			newWriter: func(c *Config, db *sql.DB) Database { return &postgresDatabase{cfg: c, db: db} },
			oldType:   "integer",
			widen:     regexp.MustCompile(`ALTER TABLE "results" ALTER COLUMN content_length TYPE BIGINT`),
		},
		"mysql": {
			newWriter: func(c *Config, db *sql.DB) Database { return &mysqlDatabase{cfg: c, db: db} },
			oldType:   "int",
			widen:     regexp.MustCompile("ALTER TABLE `results` MODIFY COLUMN content_length BIGINT NOT NULL DEFAULT '0'"),
		},
	}

	ensureSchema := func(t *testing.T, newWriter func(*Config, *sql.DB) Database, columnType string) string {
		rec := &recorder{columnType: columnType}
		db := sql.OpenDB(rec)
		t.Cleanup(func() { _ = db.Close() })
		require.NoError(t, newWriter(&Config{TableName: "results"}, db).EnsureSchema(context.Background()))
		return strings.Join(rec.queries, "\n")
	}

	for name, w := range writers {
		t.Run(name+"/new table", func(t *testing.T) {
			schema := ensureSchema(t, w.newWriter, "bigint")
			require.Regexp(t, `(?m)^\s*content_length\s+BIGINT,`, schema)
			require.NotRegexp(t, w.widen, schema, "a bigint column must be left alone")
		})
		t.Run(name+"/existing table", func(t *testing.T) {
			schema := ensureSchema(t, w.newWriter, w.oldType)
			require.Regexp(t, w.widen, schema)
		})
	}
}

package migrate

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"sort"
)

//go:embed *.sql
var files embed.FS

func Apply(db *sql.DB) error {
	names, err := fs.Glob(files, "*.sql")
	if err != nil {
		return fmt.Errorf("list migrations: %w", err)
	}
	sort.Strings(names)
	for _, name := range names {
		tx, err := db.Begin()
		if err != nil {
			return fmt.Errorf("begin migration %s: %w", name, err)
		}
		var applied bool
		if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
			tx.Rollback()
			return fmt.Errorf("create migration table: %w", err)
		}
		if err = tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version=$1)`, name).Scan(&applied); err != nil {
			tx.Rollback()
			return fmt.Errorf("check migration %s: %w", name, err)
		}
		if applied {
			if err = tx.Commit(); err != nil {
				return fmt.Errorf("finish migration check %s: %w", name, err)
			}
			continue
		}
		query, err := files.ReadFile(name)
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("read migration %s: %w", name, err)
		}
		if _, err = tx.Exec(string(query)); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %s: %w", name, err)
		}
		if _, err = tx.Exec(`INSERT INTO schema_migrations(version) VALUES($1)`, name); err != nil {
			tx.Rollback()
			return fmt.Errorf("record migration %s: %w", name, err)
		}
		if err = tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", name, err)
		}
	}
	return nil
}

package httpapi

import (
	"database/sql"
	"log"
	"runtime/debug"
	"sync"

	"gorm.io/gorm"
)

type schemaCapKey struct {
	sqlDB  *sql.DB
	table  string
	column string
}

// schemaPositiveCache remembers only positive HasTable / HasColumn results per
// underlying *sql.DB handle. Negative results are never cached so migrations
// executed later against the same DB (including tests) become visible immediately.
var schemaPositiveCache sync.Map

func schemaTableName(db *gorm.DB, dst any) string {
	if s, ok := dst.(string); ok {
		return s
	}
	stmt := &gorm.Statement{DB: db}
	if err := stmt.Parse(dst); err == nil && stmt.Schema != nil {
		return stmt.Schema.Table
	}
	return ""
}

func dbHasTable(db *gorm.DB, dst any) bool {
	if db == nil {
		return false
	}
	sqlDB, err := db.DB()
	table := schemaTableName(db, dst)
	if err == nil && sqlDB != nil && table != "" {
		key := schemaCapKey{sqlDB: sqlDB, table: table}
		if _, ok := schemaPositiveCache.Load(key); ok {
			return true
		}
		if db.Migrator().HasTable(dst) {
			schemaPositiveCache.Store(key, struct{}{})
			return true
		}
		return false
	}
	return db.Migrator().HasTable(dst)
}

func dbHasColumn(db *gorm.DB, dst any, column string) bool {
	if db == nil || column == "" {
		return false
	}
	sqlDB, err := db.DB()
	table := schemaTableName(db, dst)
	if err == nil && sqlDB != nil && table != "" {
		key := schemaCapKey{sqlDB: sqlDB, table: table, column: column}
		if _, ok := schemaPositiveCache.Load(key); ok {
			return true
		}
		if db.Migrator().HasColumn(dst, column) {
			schemaPositiveCache.Store(key, struct{}{})
			return true
		}
		return false
	}
	return db.Migrator().HasColumn(dst, column)
}

func recoverBackground(name string) {
	if r := recover(); r != nil {
		log.Printf("panic recovered in %s: %v\n%s", name, r, debug.Stack())
	}
}

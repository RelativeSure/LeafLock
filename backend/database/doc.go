// Package database opens the PostgreSQL pool and applies the schema in
// schema.go. The schema is idempotent and runs only when MigrationSchemaVersion
// changes, so every schema change bumps it (AGENTS.md).
package database

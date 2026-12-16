package services

import (
	"context"
	"log"
	"strings"
	"time"

	"leaflock/database"
)

// StartCleanupService runs RunCleanupTasks at startup and then every 24 hours.
// A failed step is logged and retried on the next run.
func StartCleanupService(db database.Database) {
	go func() {
		ctx := context.Background()
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()

		RunCleanupTasks(ctx, db)
		for range ticker.C {
			RunCleanupTasks(ctx, db)
		}
	}()
}

// CleanupResult is what one run did, for logs and tests.
type CleanupResult struct {
	UnlockedUsers int64
	DeletedNotes  int64
	FailedSteps   []string
}

// RunCleanupTasks resets failed-login counters on accounts whose lockout has
// expired, and permanently deletes notes that have been in the trash for more
// than 30 days. Sessions need no cleanup here: they expire in Redis.
//
// The note count comes from the DELETE itself. It used to come from a second
// query that counted notes still waiting, which was logged as "permanently
// deleted" (#873).
func RunCleanupTasks(ctx context.Context, db database.Database) CleanupResult {
	var res CleanupResult

	unlocked, err := db.Exec(ctx, `
		UPDATE users
		SET failed_attempts = 0
		WHERE locked_until IS NOT NULL AND locked_until < NOW()
	`)
	if err != nil {
		log.Printf("[ERROR] cleanup: resetting expired lockouts failed: %v", err)
		res.FailedSteps = append(res.FailedSteps, "lockouts")
	} else {
		res.UnlockedUsers = unlocked.RowsAffected()
	}

	deleted, err := db.Exec(ctx, `
		DELETE FROM notes
		WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL '30 days'
	`)
	if err != nil {
		log.Printf("[ERROR] cleanup: deleting notes trashed over 30 days ago failed: %v", err)
		res.FailedSteps = append(res.FailedSteps, "trashed notes")
	} else {
		res.DeletedNotes = deleted.RowsAffected()
	}

	if len(res.FailedSteps) > 0 {
		log.Printf("[WARN] cleanup finished with failures (%s): reset %d lockouts, deleted %d notes",
			strings.Join(res.FailedSteps, ", "), res.UnlockedUsers, res.DeletedNotes)
	} else {
		log.Printf("cleanup finished: reset %d lockouts, deleted %d notes trashed over 30 days ago",
			res.UnlockedUsers, res.DeletedNotes)
	}
	return res
}

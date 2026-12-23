package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"leaflock/utils"
)

// versionSnapshotInterval is the least time between two automatic versions of
// a note. Saves in between update the note without adding history.
const versionSnapshotInterval = 5 * time.Minute

// defaultVersionRetention matches the notes.retention_policy column default.
const defaultVersionRetention = 20

// contentDigest fingerprints the stored ciphertext. The content is already
// authenticated by the client's AEAD; this only identifies the stored blob,
// so a fast hash is right (a slow one here runs on every save).
func contentDigest(contentEnc []byte) []byte {
	sum := sha256.Sum256(contentEnc)
	return sum[:]
}

type execQuerier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// snapshotNoteVersion stores the note's current state as a version. Unless
// force is set it skips the snapshot when the newest version is younger than
// versionSnapshotInterval. It then prunes to the note's retention policy.
func snapshotNoteVersion(ctx context.Context, db execQuerier, noteID, userID uuid.UUID, version int, titleEnc, contentEnc, contentHash []byte, force bool) error {
	if !force {
		var last *time.Time
		if err := db.QueryRow(ctx, `SELECT MAX(created_at) FROM note_versions WHERE note_id = $1`, noteID).Scan(&last); err != nil {
			return err
		}
		if last != nil && time.Since(*last) < versionSnapshotInterval {
			return nil
		}
	}

	if _, err := db.Exec(ctx, `
		INSERT INTO note_versions (note_id, version_number, title_encrypted, content_encrypted, content_hash, created_by, key_epoch)
		SELECT $1, $2, $3, $4, $5, $6, key_epoch FROM notes WHERE id = $1
		ON CONFLICT (note_id, version_number) DO NOTHING`,
		noteID, version, titleEnc, contentEnc, contentHash, userID); err != nil {
		return err
	}
	return pruneNoteVersions(ctx, db, noteID)
}

// pruneNoteVersions keeps the newest retention_policy versions of a note.
func pruneNoteVersions(ctx context.Context, db execQuerier, noteID uuid.UUID) error {
	_, err := db.Exec(ctx, `
		DELETE FROM note_versions
		WHERE note_id = $1 AND id NOT IN (
			SELECT id FROM note_versions
			WHERE note_id = $1
			ORDER BY version_number DESC
			LIMIT (SELECT COALESCE(retention_policy, $2) FROM notes WHERE id = $1)
		)`,
		noteID, defaultVersionRetention)
	return err
}

// GetNoteVersion godoc
// @Summary Get one note version
// @Description One version's encrypted title and content and the note key that encrypted them, for previewing it or comparing it with the current note
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param version path int true "Version number"
// @Success 200 {object} map[string]interface{} "The version"
// @Failure 400 {object} map[string]interface{} "Invalid note ID or version"
// @Failure 404 {object} map[string]interface{} "Version not found"
// @Router /notes/{id}/versions/{version} [get]
func (h *NotesHandler) GetNoteVersion(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}
	versionNumber, err := strconv.Atoi(c.Params("version"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid version"})
	}

	var titleEnc, contentEnc, keyEnc []byte
	var keyEpoch int
	var createdAt time.Time
	var createdBy string
	err = h.db.QueryRow(context.Background(), `
		SELECT nv.title_encrypted, nv.content_encrypted, nv.created_at, COALESCE(u.email_plaintext, ''), k.key_encrypted, nv.key_epoch
		FROM note_versions nv
		JOIN notes n ON nv.note_id = n.id
		JOIN workspaces w ON n.workspace_id = w.id
		LEFT JOIN users u ON nv.created_by = u.id
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = w.owner_id AND k.key_epoch = nv.key_epoch
		WHERE n.id = $1 AND nv.version_number = $2 AND w.owner_id = $3 AND n.deleted_at IS NULL`,
		noteID, versionNumber, userID).Scan(&titleEnc, &contentEnc, &createdAt, &createdBy, &keyEnc, &keyEpoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(404).JSON(fiber.Map{"error": "Version not found"})
	}
	if err != nil {
		utils.LogError("Failed to fetch note version", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch version"})
	}

	return c.JSON(fiber.Map{
		"version_number":    versionNumber,
		"title_encrypted":   base64.StdEncoding.EncodeToString(titleEnc),
		"content_encrypted": base64.StdEncoding.EncodeToString(contentEnc),
		"key_encrypted":     encodeKey(keyEnc),
		"key_epoch":         keyEpoch,
		"created_at":        createdAt.Format(time.RFC3339),
		"created_by":        createdBy,
	})
}

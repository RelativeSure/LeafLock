package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

const (
	liveTicketPrefix   = "live_ticket:"
	liveTicketDuration = 30 * time.Second
)

// LiveTicket is what a ticket for /ws stands for.
type LiveTicket struct {
	UserID       uuid.UUID `json:"-"`
	SessionToken string    `json:"session_token"`
	NoteID       uuid.UUID `json:"note_id"`
}

// CreateLiveTicket returns a random ticket that TakeLiveTicket accepts once.
// Redis holds the hash of the ticket, and the session token encrypted.
func (sm *SessionManager) CreateLiveTicket(ctx context.Context, sessionToken string, noteID uuid.UUID) (string, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("failed to generate a ticket: %w", err)
	}
	ticket := base64.RawURLEncoding.EncodeToString(random)
	data, err := json.Marshal(LiveTicket{SessionToken: sessionToken, NoteID: noteID})
	if err != nil {
		return "", err
	}
	encrypted, err := sm.crypto.EncryptBytes(data)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt a ticket: %w", err)
	}
	key := liveTicketPrefix + sm.hashToken(ticket)
	if err := sm.redis.Set(ctx, key, encrypted, liveTicketDuration).Err(); err != nil {
		return "", fmt.Errorf("failed to store a ticket: %w", err)
	}
	return ticket, nil
}

// TakeLiveTicket reads a ticket and deletes it. The error is ErrSessionEnded
// unless Redis failed.
func (sm *SessionManager) TakeLiveTicket(ctx context.Context, ticket string) (*LiveTicket, error) {
	encrypted, err := sm.redis.GetDel(ctx, liveTicketPrefix+sm.hashToken(ticket)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fmt.Errorf("%w: unknown ticket", ErrSessionEnded)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read a ticket: %w", err)
	}
	data, err := sm.crypto.DecryptBytes(encrypted)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decrypt a ticket: %w", ErrSessionEnded, err)
	}
	var stored LiveTicket
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("%w: failed to read a ticket: %w", ErrSessionEnded, err)
	}
	return &stored, nil
}

// CreateLiveTicket makes a ticket for /ws that works once, for one note.
func (s *Service) CreateLiveTicket(ctx context.Context, sessionToken string, noteID uuid.UUID) (string, error) {
	return s.session.CreateLiveTicket(ctx, sessionToken, noteID)
}

// RedeemLiveTicket uses up a ticket and checks the session it was made with. The
// error is ErrSessionEnded unless Redis or the database failed.
func (s *Service) RedeemLiveTicket(ctx context.Context, ticket string) (*LiveTicket, error) {
	stored, err := s.session.TakeLiveTicket(ctx, ticket)
	if err != nil {
		return nil, err
	}
	if stored.UserID, err = s.ValidateSessionToken(ctx, stored.SessionToken); err != nil {
		return nil, err
	}
	return stored, nil
}

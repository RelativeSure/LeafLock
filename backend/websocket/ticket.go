package websocket

import (
	"context"
	"log"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"leaflock/database"
)

// TicketIssuer makes a one-time ticket that opens /ws for a session and a note.
type TicketIssuer interface {
	CreateLiveTicket(ctx context.Context, sessionToken string, noteID uuid.UUID) (string, error)
}

// TicketResponse is the response of POST /notes/{id}/live.
type TicketResponse struct {
	Ticket string `json:"ticket"`
}

// TicketHandler gives out tickets for /ws. Browsers can't set headers on a
// WebSocket, and a session token in the URL would end up in the logs of proxies.
//
// @Summary Get a ticket for live editing
// @Description Returns a ticket for GET /ws?ticket=... that works once, within 30 seconds, for this note
// @Tags Collaboration
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} TicketResponse
// @Failure 401 {object} map[string]interface{} "Unauthorized"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/live [post]
func TicketHandler(db database.Database, tickets TicketIssuer) fiber.Handler {
	return func(c *fiber.Ctx) error {
		noteID, err := uuid.Parse(c.Params("id"))
		if err != nil {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "Note not found"})
		}
		access, err := getNoteAccess(c.Context(), db, noteID, c.Locals("user_id").(uuid.UUID))
		if err == nil && !access.allowed {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "Note not found"})
		}
		var ticket string
		if err == nil {
			ticket, err = tickets.CreateLiveTicket(c.Context(), c.Locals("token").(string), noteID)
		}
		if err != nil {
			log.Printf("Live editing: failed to make a ticket: %v", err)
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "Failed to start live editing"})
		}
		return c.JSON(TicketResponse{Ticket: ticket})
	}
}

package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/suite"
)

// SearchHandlerTestSuite tests SearchHandler
type SearchHandlerTestSuite struct {
	suite.Suite
	handler *SearchHandler
}

func (suite *SearchHandlerTestSuite) SetupTest() {
	suite.handler = NewSearchHandler(nil, nil)
}

func (suite *SearchHandlerTestSuite) TestNewSearchHandler() {
	handler := NewSearchHandler(nil, nil)
	suite.NotNil(handler)
}

func (suite *SearchHandlerTestSuite) TestSearchNotes_InvalidRequest() {
	app := fiber.New()
	app.Post("/search", func(c *fiber.Ctx) error {
		c.Locals("user_id", uuid.New())
		return suite.handler.SearchNotes(c)
	})

	req := httptest.NewRequest("POST", "/search", nil)
	resp, err := app.Test(req)
	suite.NoError(err)
	suite.Equal(400, resp.StatusCode) // Bad Request

	var result map[string]interface{}
	err = json.NewDecoder(resp.Body).Decode(&result)
	suite.NoError(err)
	suite.Equal("Invalid request body", result["error"])
}

func TestSearchHandlerTestSuite(t *testing.T) {
	suite.Run(t, new(SearchHandlerTestSuite))
}

func TestPlaceholder(t *testing.T) {
	// Regression: string(rune(2)) produced "$\x02" instead of "$2".
	for n, want := range map[int]string{1: "$1", 2: "$2", 10: "$10", 123: "$123"} {
		if got := placeholder(n); got != want {
			t.Fatalf("placeholder(%d) = %q, want %q", n, got, want)
		}
	}
}

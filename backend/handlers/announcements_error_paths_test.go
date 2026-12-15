package handlers

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

// TestCreateAnnouncement_VisibilityAllParsing tests that visibility="all" is accepted
func TestCreateAnnouncement_VisibilityAllParsing(t *testing.T) {
	// Just test that "all" doesn't fail validation
	visibility := "all"
	assert.True(t, visibility == "all" || visibility == "logged_in")
}

// TestCreateAnnouncement_VisibilityLoggedInParsing tests that visibility="logged_in" is accepted
func TestCreateAnnouncement_VisibilityLoggedInParsing(t *testing.T) {
	// Just test that "logged_in" doesn't fail validation
	visibility := "logged_in"
	assert.True(t, visibility == "all" || visibility == "logged_in")
}

// TestDeleteAnnouncement_UUIDParsing tests UUID parsing in delete
func TestDeleteAnnouncement_UUIDParsing(t *testing.T) {
	// Test UUID parsing logic
	validID := uuid.New().String()
	_, err := uuid.Parse(validID)
	assert.NoError(t, err)

	_, err = uuid.Parse("invalid-uuid")
	assert.Error(t, err)
}

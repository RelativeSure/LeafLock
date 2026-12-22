package handlers

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultEncryptionVersion(t *testing.T) {
	assert.Equal(t, 2, defaultEncryptionVersion, "Default encryption version should be 2")
}

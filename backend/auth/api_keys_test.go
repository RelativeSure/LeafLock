package auth

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSessionTokenWithKeyPrefixIsNotAnAPIKey(t *testing.T) {
	// 32 bytes encoded as SessionManager does, which happen to start with llk_
	raw, err := base64.URLEncoding.DecodeString(apiKeyPrefix + strings.Repeat("A", 39) + "=")
	require.NoError(t, err)
	require.Len(t, raw, 32)
	session := base64.URLEncoding.EncodeToString(raw)
	require.True(t, strings.HasPrefix(session, apiKeyPrefix))
	require.False(t, isAPIKey(session))

	require.True(t, isAPIKey(apiKeyPrefix+base64.RawURLEncoding.EncodeToString(raw)))
}

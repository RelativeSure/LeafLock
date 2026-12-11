package handlers

import "testing"

// The frontend (frontend/src/lib/gravatar-utils.ts) must produce the same
// hash; its test uses the same expected value.
func TestGenerateGravatarURLUsesSHA256OfNormalizedEmail(t *testing.T) {
	const want = "https://www.gravatar.com/avatar/b4c9a289323b21a01c3e940f150eb9b8c542587f1abfd8f0e1cc1ffc5e475514?d=identicon&s=200"
	for _, email := range []string{"user@example.com", "  USER@Example.com  "} {
		if got := generateGravatarURL(email); got != want {
			t.Errorf("generateGravatarURL(%q) = %q, want %q", email, got, want)
		}
	}
}

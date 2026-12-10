package auth

// Config holds auth package settings. Passwords use Argon2id and sessions
// live in Redis; both are keyed from AUTH_SECRET (see config.Config), so
// this struct currently carries no fields.
type Config struct{}

// LoadConfig returns the auth configuration.
func LoadConfig() *Config {
	return &Config{}
}

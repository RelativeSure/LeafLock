package utils

// IsValidHexColor validates if a string is a valid hex color code (e.g., #FF5733)
func IsValidHexColor(color string) bool {
	if len(color) != 7 || color[0] != '#' {
		return false
	}
	for i := 1; i < 7; i++ {
		c := color[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ErrInvalidBody is the error message for every request whose body
// BodyParser can't read: malformed JSON, or a field of the wrong type.
const ErrInvalidBody = "Request body is not valid JSON for this endpoint"

package websocket

// WSMessage is one frame on /ws, in both directions. Content of messages between
// clients is encrypted in the browser; the server passes it on as it is.
type WSMessage struct {
	Type   string `json:"type"`
	NoteID string `json:"note_id,omitempty"`
	// UserID and ConnectionID say who sent the message. The server sets them.
	UserID       string `json:"user_id,omitempty"`
	ConnectionID string `json:"connection_id,omitempty"`
	// FromOwner is true when the sender owns the note. Also set by the server.
	FromOwner bool `json:"from_owner,omitempty"`
	// To is the only connection that gets the message; empty means all others.
	To      string      `json:"to,omitempty"`
	Content interface{} `json:"content,omitempty"`
}

// PresenceMessage is sent to the note's other connections when someone connects
// or disconnects.
type PresenceMessage struct {
	UserID  string `json:"user_id"`
	Status  string `json:"status"` // "online", "offline"
	CanEdit bool   `json:"can_edit"`
}

// WelcomeMessage is the first message on a connection.
type WelcomeMessage struct {
	// Editors are the connections that were there before and may edit. Without
	// any, this client starts the shared document.
	Editors  []string `json:"editors"`
	CanEdit  bool     `json:"can_edit"`
	KeyEpoch int      `json:"key_epoch"`
}

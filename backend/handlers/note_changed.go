package handlers

import "github.com/google/uuid"

// noteChangeListener is embedded by handlers that take access to a note away,
// change it, or give the note a new key. Live editing then checks the note's open
// connections (websocket.Hub.NoteChanged).
type noteChangeListener struct {
	listener func(noteID uuid.UUID)
}

// OnNoteChanged sets what is called with the note's ID after the change is saved.
func (l *noteChangeListener) OnNoteChanged(listener func(noteID uuid.UUID)) { l.listener = listener }

func (l *noteChangeListener) announceChange(noteID uuid.UUID) {
	if l.listener != nil {
		l.listener(noteID)
	}
}

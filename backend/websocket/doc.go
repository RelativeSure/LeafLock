// Package websocket relays messages between users who have the same note open.
//
// GET /ws?note_id=<uuid>&token=<session token> is authenticated in routes.go
// before the upgrade. HandleWebSocket then checks that the user owns the note
// or is a collaborator on it, registers the connection with the Hub and
// forwards "edit", "cursor" and "presence" messages to the note's other
// connections. The hub sends "presence" itself on connect and disconnect, and
// NotificationsHandler pushes "notification" messages through BroadcastToUser.
//
// The server stores nothing received here and never reads Content; clients
// must encrypt note text before sending it. State lives in memory in one
// process, so replicas don't share connections.
//
// Read-only collaborators' "edit" messages are dropped, frames over 1 MiB
// close the connection, and a client whose 256-message buffer fills is
// disconnected. A user may hold several connections (tabs) on one note.
//
// It is meant for live collaborative editing. No client uses it yet; #893
// lists what that needs.
package websocket

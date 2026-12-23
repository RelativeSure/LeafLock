// Package websocket relays messages between people who have the same shared note
// open, for live editing (#893).
//
// POST /notes/:id/live gives a ticket, and routes.go redeems it on GET
// /ws?ticket=... before the upgrade. HandleWebSocket then checks the access to
// the note, registers the connection with the Hub and relays its messages. The
// hub of each replica gets the messages of all others through Redis.
//
// Every RecheckInterval, and at once after Hub.NoteChanged, a connection checks
// its session and the access to the note again and closes when either ended or
// the note's key or the user's permission changed (#1069).
//
// The server stores no messages and never reads their Content, which browsers
// encrypt with the note's key. docs/src/content/docs/api/websocket.mdx describes
// the messages and limits.
package websocket

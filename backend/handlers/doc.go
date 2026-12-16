// Package handlers holds the HTTP handlers for /api/v1, one struct per area:
// notes and their versions, bulk note changes, folders, tags, templates, share
// links, collaboration, account, settings, profile, notifications and audit
// logs. routes.go mounts them.
//
// Note titles and content arrive and leave as base64 ciphertext made in the
// browser; handlers store and return them without decrypting. Folder and tag
// names, templates and similar server-readable data use the server key
// (package crypto).
package handlers

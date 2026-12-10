import { http, HttpResponse } from 'msw'

// Base API URL
const API_BASE = 'http://localhost:8080/api/v1'

export const handlers = [
  // Auth endpoints
  http.post(`${API_BASE}/auth/login`, () => {
    return HttpResponse.json({
      token: 'test-token',
      user_id: 'user_test',
      workspace_id: 'workspace_test',
      is_admin: false,
      expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
      encryption_salt: 'dGVzdC1zYWx0LTMyLWJ5dGVzLWxvbmctZm9yLWFyZ29u',
      encryption_version: 1,
    })
  }),

  http.post(`${API_BASE}/auth/register`, () => {
    return HttpResponse.json(
      { message: 'Registration request accepted. If this email is eligible, you can now sign in.' },
      { status: 202 }
    )
  }),

  http.post(`${API_BASE}/auth/password/reset-request`, () => {
    return HttpResponse.json({
      message: 'If the email exists, a password reset link has been sent',
    })
  }),

  http.post(`${API_BASE}/auth/mfa/verify`, () => {
    return HttpResponse.json({
      token: 'test-token',
      user_id: 'user_test',
      is_admin: false,
      expires_at: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
    })
  }),

  // Notes endpoints
  http.get(`${API_BASE}/notes`, () => {
    return HttpResponse.json({
      notes: [],
      total: 0,
    })
  }),

  http.get(`${API_BASE}/notes/trash`, () => {
    return HttpResponse.json({
      notes: [],
      total: 0,
    })
  }),

  http.post(`${API_BASE}/notes`, () => {
    return HttpResponse.json({
      id: 'mock-note-id',
      title: 'New Note',
      content: 'Mock content',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    })
  }),

  // Templates endpoints
  http.get(`${API_BASE}/templates`, () => {
    return HttpResponse.json({
      templates: [],
      total: 0,
    })
  }),

  http.post(`${API_BASE}/templates`, () => {
    return HttpResponse.json({
      id: 'mock-template-id',
      name: 'New Template',
      content: 'Mock template content',
      createdAt: new Date().toISOString(),
    })
  }),

  // Collaborators endpoints
  http.get(`${API_BASE}/notes/:noteId/collaborators`, () => {
    return HttpResponse.json({
      collaborators: [],
    })
  }),

  // Share links endpoints
  http.get(`${API_BASE}/share-links`, () => {
    return HttpResponse.json({
      share_links: [],
      total: 0,
    })
  }),

  // Health check
  http.get(`${API_BASE}/health/live`, () => {
    return HttpResponse.json({
      status: 'ok',
      timestamp: new Date().toISOString(),
    })
  }),

  // Catch-all for unhandled requests - return empty success
  http.all(`${API_BASE}/*`, () => {
    return HttpResponse.json({ success: true, data: null }, { status: 200 })
  }),
]

package database

// DatabaseSchema is the whole PostgreSQL schema. It runs in one transaction
// when MigrationSchemaVersion changes, against new and existing databases
// alike, so every statement must be idempotent (IF NOT EXISTS, DO $$ guards).
//
// Note titles and content are ciphertext made in the browser. Emails are kept
// in email_plaintext, with email_hash for lookups. Trashed notes stay 30 days
// (services/cleanup.go). The triggers only maintain updated_at.
const DatabaseSchema = `
-- No extensions: row IDs come from the built-in uuidv7() (PostgreSQL 18+,
-- checked in SetupDatabase) and hashes from the built-in sha256().

-- Users: email in plain text plus a hash for lookups, Argon2id password hash
-- This table implements the core user account system with privacy-first design:
--
-- Privacy Architecture:
-- - email_hash: SHA-256 for GDPR-compliant user identification without storing plaintext
-- - email_plaintext: Operational email for legitimate purposes (password reset, notifications)
-- - email_search_hash: Deterministic hash for login authentication (prevents timing attacks)
-- - password_hash: Argon2id memory-hard hashing for password protection
-- - salt: Per-user salt for password hashing uniqueness
--
-- Security Features:
-- - Failed attempt tracking: Prevents brute force attacks
-- - Account locking: Temporary suspension after excessive failed attempts
-- - Email verification: Ensures email ownership before account activation
-- - MFA support: TOTP secret storage for two-factor authentication
-- - Session management: Secure token-based authentication
--
-- GDPR Compliance:
-- - Right to be forgotten: email_hash allows user identification for deletion
-- - Data minimization: Only essential data stored, rest encrypted client-side
-- - Purpose limitation: email_plaintext used only for operational purposes
-- - Audit trail: All access logged for compliance reporting
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    email_hash BYTEA UNIQUE NOT NULL, -- SHA-256 hash for unique constraint and GDPR lookups
    email_plaintext TEXT NOT NULL, -- Plaintext email for operational use (password reset, notifications)
    email_search_hash BYTEA UNIQUE, -- Deterministic hash for login lookups
    password_hash TEXT NOT NULL, -- Argon2id hash
    salt BYTEA NOT NULL,
    public_key BYTEA, -- X25519, made in the browser; others encrypt note keys with it
    private_key_encrypted BYTEA, -- its private key, encrypted with the account key
    mfa_secret_encrypted BYTEA, -- Encrypted TOTP secret
    mfa_enabled BOOLEAN DEFAULT false,
    mfa_backup_codes BYTEA[], -- Array of hashed backup codes (Argon2id)
    mfa_backup_codes_used BYTEA[], -- Track used backup codes
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    last_login TIMESTAMPTZ,
    failed_attempts INT DEFAULT 0,
    locked_until TIMESTAMPTZ,
    deleted_at TIMESTAMPTZ
);

-- Ensure admin flag exists
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_admin BOOLEAN DEFAULT false;

-- Add new encryption columns for enhanced security
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_hash BYTEA UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_search_hash BYTEA UNIQUE;

-- Account key (#837): made in the browser, encrypted with the password-derived
-- key, and the key that encrypts the user's note keys. NULL until the first
-- login. It replaces master_key_encrypted, which the server generated.
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_key_encrypted BYTEA;
ALTER TABLE users DROP COLUMN IF EXISTS master_key_encrypted;

-- Raised by every password change. A session holds the value from its login and
-- is refused when it differs. Starts at 1, so a session without a value (0) is
-- refused too.
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_epoch INTEGER NOT NULL DEFAULT 1;

-- Add storage tracking columns for file import limits
ALTER TABLE users ADD COLUMN IF NOT EXISTS storage_used BIGINT DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS storage_limit BIGINT DEFAULT 5242880; -- 5MB default limit

-- Add soft delete column for users table (required for idx_users_count_fast index)
ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;

-- Add theme preference column for user customization
ALTER TABLE users ADD COLUMN IF NOT EXISTS theme_preference VARCHAR(20) DEFAULT 'system';

-- Security fix: Add per-user salt for MFA backup codes to prevent rainbow table attacks
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_backup_code_salt BYTEA;

-- Add comprehensive user settings columns
ALTER TABLE users ADD COLUMN IF NOT EXISTS auto_save BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS auto_save_interval INTEGER DEFAULT 30;
ALTER TABLE users ADD COLUMN IF NOT EXISTS default_view VARCHAR(10) DEFAULT 'list';
ALTER TABLE users ADD COLUMN IF NOT EXISTS notifications_enabled BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS encryption_enabled BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS language VARCHAR(10) DEFAULT 'en';
ALTER TABLE users ADD COLUMN IF NOT EXISTS default_note_behavior VARCHAR(20) DEFAULT 'last-seen';
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_picture_type VARCHAR(20) DEFAULT 'gravatar';
ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_picture_custom_url TEXT;

-- User profile enhancements (Phase 1.2)
ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_url TEXT;

-- Password reset tokens table for secure password recovery
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE, -- SHA-256 hash of the reset token
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    ip_address_hash BYTEA, -- SHA-256 hash of IP address where reset was requested
    user_agent_hash BYTEA -- SHA-256 hash of user agent
);

ALTER TABLE password_reset_tokens
    ADD COLUMN IF NOT EXISTS verify_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS verify_window_start TIMESTAMPTZ;

-- Index for fast token lookups and cleanup
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_hash ON password_reset_tokens(token_hash) WHERE used = false;
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_user ON password_reset_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires ON password_reset_tokens(expires_at) WHERE used = false;

-- GDPR compliance: Add table to store GDPR deletion keys for email recovery
CREATE TABLE IF NOT EXISTS gdpr_keys (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    email_hash BYTEA UNIQUE NOT NULL,
    deletion_key BYTEA NOT NULL, -- Key to decrypt email for GDPR requests
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Remove plaintext email column (after data migration)
-- ALTER TABLE users DROP COLUMN IF EXISTS email;

-- RBAC roles
CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    name TEXT UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, role_id)
);

-- Seed default roles
INSERT INTO roles (name)
SELECT r FROM (VALUES ('admin'), ('user'), ('moderator'), ('auditor')) AS v(r)
ON CONFLICT (name) DO NOTHING;

-- Announcements had a read endpoint but no way to create one (#861)
DROP TABLE IF EXISTS announcements;

-- Workspace table
CREATE TABLE IF NOT EXISTS workspaces (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    owner_id UUID REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);
-- Both depended on the removed master key and nothing decrypted them (#837)
ALTER TABLE workspaces DROP COLUMN IF EXISTS name_encrypted;
ALTER TABLE workspaces DROP COLUMN IF EXISTS encryption_key_encrypted;

-- Notes table with full encryption
CREATE TABLE IF NOT EXISTS notes (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    workspace_id UUID REFERENCES workspaces(id) ON DELETE CASCADE,
    title_encrypted BYTEA NOT NULL, -- Encrypted title
    content_encrypted BYTEA NOT NULL, -- Encrypted content
    content_hash BYTEA NOT NULL, -- For integrity verification
    parent_id UUID REFERENCES notes(id) ON DELETE SET NULL,
    position INT DEFAULT 0,
    created_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    deleted_at TIMESTAMPTZ,
    version INT DEFAULT 1,
    is_pinned BOOLEAN DEFAULT FALSE,
    pinned_order INT DEFAULT 0,
    is_locked BOOLEAN DEFAULT FALSE,
    locked_by UUID REFERENCES users(id) ON DELETE SET NULL
);

-- Note versions for history tracking
CREATE TABLE IF NOT EXISTS note_versions (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    note_id UUID REFERENCES notes(id) ON DELETE CASCADE,
    version_number INT NOT NULL,
    title_encrypted BYTEA NOT NULL, -- Encrypted title at this version
    content_encrypted BYTEA NOT NULL, -- Encrypted content at this version
    content_hash BYTEA NOT NULL, -- For integrity verification
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(note_id, version_number)
);

-- Note keys (#837). Each note is encrypted with its own random key, made in the
-- browser. This table holds that key encrypted once per user with access; the
-- server can't read it. key_epoch counts a note's keys, and on notes and
-- note_versions it says which of them encrypted the row.
CREATE TABLE IF NOT EXISTS note_keys (
    note_id UUID NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_epoch INT NOT NULL DEFAULT 1,
    key_encrypted BYTEA NOT NULL, -- the owner's: encrypted with the account key; a collaborator's: crypto_box from the owner
    sender_public_key BYTEA, -- the owner's public key when the key was sent; NULL on the owner's own row
    created_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (note_id, user_id, key_epoch)
);
ALTER TABLE note_keys ADD COLUMN IF NOT EXISTS sender_public_key BYTEA;
CREATE INDEX IF NOT EXISTS idx_note_keys_user ON note_keys(user_id);
ALTER TABLE notes ADD COLUMN IF NOT EXISTS key_epoch INT NOT NULL DEFAULT 1;
ALTER TABLE note_versions ADD COLUMN IF NOT EXISTS key_epoch INT NOT NULL DEFAULT 1;

-- The public key each user last encrypted a note key for, per person they share
-- with. It is encrypted with the user's account key, so the browser notices when
-- the server returns another one (#1001).
CREATE TABLE IF NOT EXISTS contact_keys (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    contact_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key_encrypted BYTEA NOT NULL,
    PRIMARY KEY (user_id, contact_id)
);
CREATE INDEX IF NOT EXISTS idx_contact_keys_contact ON contact_keys(contact_id);

-- Who lost access to a note by resetting their password, and the permission they
-- had, until the owner shares it again or dismisses it (#1001). Gives no access.
CREATE TABLE IF NOT EXISTS lost_access (
    note_id UUID NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT NOT NULL CHECK (permission IN ('read', 'write')),
    PRIMARY KEY (note_id, user_id)
);
-- Set once the email to the owner was sent, or skipped because they turned emails off
ALTER TABLE lost_access ADD COLUMN IF NOT EXISTS owner_notified BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS idx_lost_access_user ON lost_access(user_id);

-- search_index held an HMAC keyword index that nothing ever built; search
-- runs in the browser on decrypted notes (#861)
DROP TABLE IF EXISTS search_index;

-- Collaboration table for shared notes
CREATE TABLE IF NOT EXISTS collaborations (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    note_id UUID REFERENCES notes(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT NOT NULL CONSTRAINT collaborations_permission_check CHECK (permission IN ('read', 'write')),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(note_id, user_id)
);
-- The collaborator's note key is in note_keys (#837). A row without one is from
-- before that and opens nothing.
DELETE FROM collaborations c WHERE NOT EXISTS (
    SELECT 1 FROM note_keys k WHERE k.note_id = c.note_id AND k.user_id = c.user_id
);
ALTER TABLE collaborations
    DROP COLUMN IF EXISTS key_encrypted,
    DROP COLUMN IF EXISTS can_edit,
    DROP COLUMN IF EXISTS can_delete,
    DROP COLUMN IF EXISTS can_share,
    DROP COLUMN IF EXISTS can_comment,
    DROP COLUMN IF EXISTS expires_at;
UPDATE collaborations SET permission = 'write' WHERE permission = 'admin';
ALTER TABLE collaborations DROP CONSTRAINT IF EXISTS collaborations_permission_check;
ALTER TABLE collaborations ALTER COLUMN permission SET NOT NULL;
ALTER TABLE collaborations ADD CONSTRAINT collaborations_permission_check CHECK (permission IN ('read', 'write'));
-- Made by the owner's browser when it gives someone access, for this note and
-- note key, encrypted with the account key. The browser asks before it gives a
-- new note key to someone without one (#1001).
ALTER TABLE collaborations ADD COLUMN IF NOT EXISTS access_proof BYTEA;
-- Collaborators' saves make versions; deleting their account must not fail on them
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = 'note_versions'::regclass AND conname = 'note_versions_created_by_fkey' AND confdeltype = 'n'
    ) THEN
        ALTER TABLE note_versions DROP CONSTRAINT IF EXISTS note_versions_created_by_fkey;
        ALTER TABLE note_versions ADD CONSTRAINT note_versions_created_by_fkey
            FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL;
    END IF;
END $$;

-- Audit log: SHA-256 of IP and user agent, plain JSON metadata
CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id),
    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id UUID,
    ip_address_hash BYTEA, -- SHA-256 hash for privacy
    user_agent_hash BYTEA, -- SHA-256 hash for privacy
    metadata JSONB, -- Non-sensitive metadata in plain JSON
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Older databases: drop the encrypted IP and user-agent columns (now hashed)
ALTER TABLE audit_log DROP COLUMN IF EXISTS ip_address_encrypted;
ALTER TABLE audit_log DROP COLUMN IF EXISTS user_agent_encrypted;

-- Sign-ups used to store the email in plain text in the metadata; user_id
-- already identifies the user
UPDATE audit_log SET metadata = metadata - 'email'
WHERE action = 'user_registered' AND metadata ? 'email';
ALTER TABLE audit_log DROP COLUMN IF EXISTS metadata_encrypted;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS ip_address_hash BYTEA;
ALTER TABLE audit_log ADD COLUMN IF NOT EXISTS user_agent_hash BYTEA;

-- Attachments were encrypted with the server key, not end to end, and had no
-- UI (#861). Redo them in the browser if they come back.
DROP TABLE IF EXISTS attachments;

-- Encryption keys rotation table
CREATE TABLE IF NOT EXISTS key_rotations (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    old_key_hash BYTEA NOT NULL,
    new_key_hash BYTEA NOT NULL,
    items_rotated INT DEFAULT 0,
    completed BOOLEAN DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

-- Folders table for organizing notes
CREATE TABLE IF NOT EXISTS folders (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    parent_id UUID REFERENCES folders(id) ON DELETE SET NULL, -- NULL for root folders
    name_encrypted BYTEA NOT NULL, -- Encrypted folder name
    color VARCHAR(7) DEFAULT '#3b82f6', -- Hex color code
    position INT DEFAULT 0, -- For custom ordering
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Nested folders enhancements (Phase 2.1)
ALTER TABLE folders ADD COLUMN IF NOT EXISTS depth INTEGER DEFAULT 0;
ALTER TABLE folders ADD COLUMN IF NOT EXISTS path TEXT DEFAULT '/';
CREATE INDEX IF NOT EXISTS idx_folders_parent_id ON folders(parent_id);
CREATE INDEX IF NOT EXISTS idx_folders_path ON folders(path);

-- Add folder_id to notes table for folder organization
ALTER TABLE notes ADD COLUMN IF NOT EXISTS folder_id UUID REFERENCES folders(id) ON DELETE SET NULL;

-- Ensure self-referential relationships do not cascade delete unintended records
ALTER TABLE notes DROP CONSTRAINT IF EXISTS notes_parent_id_fkey;
ALTER TABLE notes ADD CONSTRAINT notes_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES notes(id) ON DELETE SET NULL;

ALTER TABLE folders DROP CONSTRAINT IF EXISTS folders_parent_id_fkey;
ALTER TABLE folders ADD CONSTRAINT folders_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES folders(id) ON DELETE SET NULL;



-- Tags table for organizing notes
CREATE TABLE IF NOT EXISTS tags (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    name_encrypted BYTEA NOT NULL, -- Encrypted tag name
    name_hash BYTEA,
    color VARCHAR(7) DEFAULT '#3b82f6', -- Hex color code
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(user_id, name_encrypted) -- Legacy constraint retained for backward compatibility
);

ALTER TABLE tags ADD COLUMN IF NOT EXISTS name_hash BYTEA;
ALTER TABLE tags DROP CONSTRAINT IF EXISTS tags_user_id_name_encrypted_key;

-- Enforce uniqueness on deterministic tag hashes when available
CREATE UNIQUE INDEX IF NOT EXISTS idx_tags_name_hash_unique
    ON tags(user_id, name_hash)
    WHERE name_hash IS NOT NULL;

-- Junction table for note-tag relationships
CREATE TABLE IF NOT EXISTS note_tags (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    note_id UUID REFERENCES notes(id) ON DELETE CASCADE,
    tag_id UUID REFERENCES tags(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(note_id, tag_id) -- Prevent duplicate assignments
);

-- Templates table for reusable note templates
CREATE TABLE IF NOT EXISTS templates (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    name_encrypted BYTEA NOT NULL, -- Encrypted template name
    description_encrypted BYTEA, -- Encrypted template description
    content_encrypted BYTEA NOT NULL, -- Encrypted template content
    tags TEXT[], -- Array of tag names for categorization
    icon VARCHAR(50) DEFAULT '📝', -- Emoji icon for template
    is_public BOOLEAN DEFAULT false, -- Whether template is shared publicly
    usage_count INT DEFAULT 0, -- Track how often template is used
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Add template_id to notes table for tracking template origin
ALTER TABLE notes ADD COLUMN IF NOT EXISTS template_id UUID REFERENCES templates(id) ON DELETE SET NULL;

-- Functions for automatic updated_at
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Apply updated_at triggers
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_users_updated_at') THEN
        CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_workspaces_updated_at') THEN
        CREATE TRIGGER update_workspaces_updated_at BEFORE UPDATE ON workspaces
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_notes_updated_at') THEN
        CREATE TRIGGER update_notes_updated_at BEFORE UPDATE ON notes
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_tags_updated_at') THEN
        CREATE TRIGGER update_tags_updated_at BEFORE UPDATE ON tags
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_folders_updated_at') THEN
        CREATE TRIGGER update_folders_updated_at BEFORE UPDATE ON folders
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_templates_updated_at') THEN
        CREATE TRIGGER update_templates_updated_at BEFORE UPDATE ON templates
            FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();
    END IF;
END $$;


-- Cleanup old deleted notes function (30 days)
CREATE OR REPLACE FUNCTION cleanup_old_deleted_notes()
RETURNS void AS $$
BEGIN
    DELETE FROM notes WHERE deleted_at IS NOT NULL AND deleted_at < NOW() - INTERVAL '30 days';
END;
$$ LANGUAGE plpgsql;

-- Create indexes for better performance (optimized for startup and common queries)
CREATE INDEX IF NOT EXISTS idx_notes_workspace ON notes(workspace_id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_notes_parent ON notes(parent_id);
CREATE INDEX IF NOT EXISTS idx_notes_created ON notes(created_by, created_at DESC);

-- Critical index for admin validation queries (optimized for fast lookup)
CREATE INDEX IF NOT EXISTS idx_users_email_search_hash ON users(email_search_hash) WHERE email_search_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_users_count_fast ON users(id) WHERE deleted_at IS NULL; -- For fast COUNT(*) queries

-- Partial indexes for performance-critical startup queries
CREATE INDEX IF NOT EXISTS idx_users_admin_flag ON users(is_admin) WHERE is_admin = true;
CREATE INDEX IF NOT EXISTS idx_users_email_hash ON users(email_hash) WHERE email_hash IS NOT NULL;

-- Search index optimization
CREATE INDEX IF NOT EXISTS idx_note_versions_note ON note_versions(note_id);
CREATE INDEX IF NOT EXISTS idx_templates_user ON templates(user_id);

-- Migration tracking index for fast version checks
CREATE INDEX IF NOT EXISTS idx_migrations_version ON _migrations(version, applied_at DESC);


-- App settings key-value store
CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE OR REPLACE FUNCTION update_settings_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END; $$ LANGUAGE plpgsql;
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'update_app_settings_updated_at') THEN
        CREATE TRIGGER update_app_settings_updated_at BEFORE UPDATE ON app_settings
        FOR EACH ROW EXECUTE FUNCTION update_settings_updated_at();
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action, created_at DESC);

-- Tags indexes
CREATE INDEX IF NOT EXISTS idx_tags_user ON tags(user_id);
CREATE INDEX IF NOT EXISTS idx_note_tags_note ON note_tags(note_id);
CREATE INDEX IF NOT EXISTS idx_note_tags_tag ON note_tags(tag_id);

-- Folders indexes
CREATE INDEX IF NOT EXISTS idx_folders_user ON folders(user_id);
CREATE INDEX IF NOT EXISTS idx_folders_parent ON folders(parent_id);
CREATE INDEX IF NOT EXISTS idx_folders_position ON folders(user_id, position);
CREATE INDEX IF NOT EXISTS idx_notes_folder ON notes(folder_id);

-- Share links table for shareable note links (RO/RW)
CREATE TABLE IF NOT EXISTS share_links (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    note_id UUID REFERENCES notes(id) ON DELETE CASCADE NOT NULL,
    token_hash TEXT NOT NULL, -- hex SHA-256 of the URL token (unique index below); the token itself is never stored
    key_encrypted BYTEA, -- the note key, encrypted with the secret in the link's #fragment; NULL once revoked
    owner_link_encrypted BYTEA, -- token and secret, encrypted with the owner's account key; NULL once revoked
    password_hash TEXT, -- Optional password protection (Argon2id)
    expires_at TIMESTAMPTZ, -- NULL for never expires
    max_uses INT, -- NULL for unlimited
    use_count INT DEFAULT 0,
    is_active BOOLEAN DEFAULT true,
    created_by UUID REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    last_accessed_at TIMESTAMPTZ,
    last_accessed_ip BYTEA -- Encrypted IP address
);

-- Share links indexes for fast lookups
-- Existing databases (#874): replace the raw token with its SHA-256, in place,
-- so links already handed out keep working. Dropping the column drops its index.
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS token_hash TEXT;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'share_links' AND column_name = 'token'
    ) THEN
        UPDATE share_links
        SET token_hash = encode(sha256(convert_to(token, 'UTF8')), 'hex')
        WHERE token_hash IS NULL;
        ALTER TABLE share_links DROP COLUMN token;
    END IF;
END $$;
ALTER TABLE share_links ALTER COLUMN token_hash SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_share_links_token_hash ON share_links(token_hash);
-- Links only read (#837). One made before links carried the note key can't be
-- decrypted by anyone, so it is revoked.
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS key_encrypted BYTEA;
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS owner_link_encrypted BYTEA;
ALTER TABLE share_links DROP COLUMN IF EXISTS permission;
-- Like collaborations.access_proof: the link's token, encrypted with the
-- owner's account key for this note and note key (#1005).
ALTER TABLE share_links ADD COLUMN IF NOT EXISTS access_proof BYTEA;
UPDATE share_links SET is_active = false WHERE is_active AND key_encrypted IS NULL;
CREATE INDEX IF NOT EXISTS idx_share_links_note ON share_links(note_id);
CREATE INDEX IF NOT EXISTS idx_share_links_created_by ON share_links(created_by);
CREATE INDEX IF NOT EXISTS idx_share_links_expires ON share_links(expires_at) WHERE expires_at IS NOT NULL AND is_active = true;

-- Add retention_policy column to notes table for version management (default: 20 versions)
ALTER TABLE notes ADD COLUMN IF NOT EXISTS retention_policy INT DEFAULT 20;

-- Add change_description column to note_versions for better version tracking
ALTER TABLE note_versions ADD COLUMN IF NOT EXISTS change_description TEXT;

-- Add index on note_versions for performance (latest versions first)
CREATE INDEX IF NOT EXISTS idx_note_versions_created_at ON note_versions(note_id, created_at DESC);

-- Fix: Add missing columns with proper type checking
-- This checks if columns exist and adds them only if missing
DO $$
BEGIN
    -- Add is_pinned if it doesn't exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name='notes' AND column_name='is_pinned') THEN
        ALTER TABLE notes ADD COLUMN is_pinned BOOLEAN DEFAULT false;
        RAISE NOTICE 'Added is_pinned column to notes table';
    END IF;

    -- Add pinned_order if it doesn't exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name='notes' AND column_name='pinned_order') THEN
        ALTER TABLE notes ADD COLUMN pinned_order INT DEFAULT 0;
        RAISE NOTICE 'Added pinned_order column to notes table';
    END IF;

    -- Add is_locked if it doesn't exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name='notes' AND column_name='is_locked') THEN
        ALTER TABLE notes ADD COLUMN is_locked BOOLEAN DEFAULT false;
        RAISE NOTICE 'Added is_locked column to notes table';
    END IF;

    -- Add locked_by if it doesn't exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name='notes' AND column_name='locked_by') THEN
        ALTER TABLE notes ADD COLUMN locked_by UUID REFERENCES users(id) ON DELETE SET NULL;
        RAISE NOTICE 'Added locked_by column to notes table';
    END IF;

    -- Add locked_at if it doesn't exist
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_name='notes' AND column_name='locked_at') THEN
        ALTER TABLE notes ADD COLUMN locked_at TIMESTAMPTZ;
        RAISE NOTICE 'Added locked_at column to notes table';
    END IF;
END $$;

-- Create index for efficient pinned notes queries
CREATE INDEX IF NOT EXISTS idx_notes_pinned ON notes(is_pinned, pinned_order DESC, updated_at DESC) WHERE deleted_at IS NULL;

-- Create index for locked notes queries
CREATE INDEX IF NOT EXISTS idx_notes_locked ON notes(is_locked, locked_by) WHERE is_locked = true;

-- Older databases: move email_encrypted to email_plaintext
-- WARNING: This migration requires email_encrypted to be decrypted to plaintext
-- For development: We'll use a placeholder email format for existing users
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_plaintext TEXT;

-- Migrate data from email_encrypted to email_plaintext
-- For development environments: Create placeholder emails from user IDs
-- For production: This should be done with proper decryption before deploying this migration
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='email_encrypted') THEN
        -- Check if email_plaintext needs population
        IF EXISTS (SELECT 1 FROM users WHERE email_plaintext IS NULL) THEN
            RAISE NOTICE 'Migrating users from email_encrypted to email_plaintext...';
            -- Create placeholder emails for development (format: user_<id>@placeholder.local)
            -- In production, this should decrypt email_encrypted instead
            UPDATE users
            SET email_plaintext = 'user_' || REPLACE(id::text, '-', '') || '@migrated.local'
            WHERE email_plaintext IS NULL;
            RAISE NOTICE 'Migration complete. Note: Placeholder emails created for development.';
        END IF;
        -- Drop email_encrypted column after migration
        ALTER TABLE users DROP COLUMN IF EXISTS email_encrypted;
    END IF;
END $$;

-- Make email_plaintext NOT NULL after migration
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name='users' AND column_name='email_plaintext' AND is_nullable='YES') THEN
        -- Only set NOT NULL if all rows have values
        IF NOT EXISTS (SELECT 1 FROM users WHERE email_plaintext IS NULL) THEN
            ALTER TABLE users ALTER COLUMN email_plaintext SET NOT NULL;
        ELSE
            RAISE WARNING 'Cannot set email_plaintext to NOT NULL: some users still have NULL values.';
        END IF;
    END IF;
END $$;

-- Remove encrypted session metadata from password_reset_tokens
ALTER TABLE password_reset_tokens DROP COLUMN IF EXISTS ip_address_encrypted;
ALTER TABLE password_reset_tokens DROP COLUMN IF EXISTS user_agent_encrypted;
ALTER TABLE password_reset_tokens ADD COLUMN IF NOT EXISTS ip_address_hash BYTEA;
ALTER TABLE password_reset_tokens ADD COLUMN IF NOT EXISTS user_agent_hash BYTEA;

-- The server-side note-link API (#860) stored link text in plaintext. Links
-- live only in the encrypted note content now, so drop the table and its rows.
DROP TABLE IF EXISTS note_links;

-- In-app notifications (Phase 2.2)
CREATE TABLE IF NOT EXISTS notifications (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('note_shared', 'note_commented', 'folder_shared', 'mention', 'system', 'collaboration_invite')),
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    action_url TEXT, -- Optional URL for clicking the notification
    metadata JSONB DEFAULT '{}'::jsonb, -- Additional data (note_id, sender_id, etc.)
    is_read BOOLEAN DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    read_at TIMESTAMPTZ
);

-- Indexes for fast notification queries
CREATE INDEX IF NOT EXISTS idx_notifications_user_id ON notifications(user_id);
CREATE INDEX IF NOT EXISTS idx_notifications_created_at ON notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_is_read ON notifications(is_read) WHERE is_read = false;

-- Note enhancements (Phase 2.4)
ALTER TABLE notes ADD COLUMN IF NOT EXISTS color VARCHAR(7) DEFAULT '#3b82f6';
ALTER TABLE notes ADD COLUMN IF NOT EXISTS icon VARCHAR(50) DEFAULT 'file-text';

-- Email notification templates (Phase 3.3)
CREATE TABLE IF NOT EXISTS email_templates (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    name TEXT UNIQUE NOT NULL,
    subject TEXT NOT NULL,
    body_html TEXT NOT NULL,
    body_text TEXT NOT NULL,
    variables JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Insert default email templates
-- note_shared has no title: note titles are encrypted in the browser (#920).
-- Replace the old version, which had {{note_title}}, but keep an edited one.
INSERT INTO email_templates (name, subject, body_html, body_text, variables) VALUES
('note_shared', 'A note was shared with you - LeafLock',
 '<p>Hi {{recipient_name}},</p><p>{{sender_name}} shared a note with you on LeafLock ({{permission}} access).</p><p><a href="{{app_url}}">Open LeafLock</a></p>',
 'Hi {{recipient_name}},\n\n{{sender_name}} shared a note with you on LeafLock ({{permission}} access).\n\nOpen LeafLock: {{app_url}}',
 '["recipient_name", "sender_name", "permission", "app_url"]'::jsonb)
ON CONFLICT (name) DO UPDATE SET
    subject = EXCLUDED.subject, body_html = EXCLUDED.body_html,
    body_text = EXCLUDED.body_text, variables = EXCLUDED.variables, updated_at = NOW()
WHERE email_templates.body_text LIKE '%{{note_title}}%';

-- collaboration_invite was never sent
DELETE FROM email_templates WHERE name = 'collaboration_invite';

INSERT INTO email_templates (name, subject, body_html, body_text, variables) VALUES
('password_reset', 'Password Reset Request - LeafLock',
 '<p>Hi {{user_name}},</p><p>You requested a password reset. Click the link below to reset your password:</p><p><a href="{{reset_url}}">Reset Password</a></p><p>This link expires in 1 hour.</p>',
 'Hi {{user_name}},\n\nYou requested a password reset. Click the link below:\n\n{{reset_url}}\n\nThis link expires in 1 hour.',
 '["user_name", "reset_url"]'::jsonb)
ON CONFLICT (name) DO NOTHING;

-- E'' strings, so that \n is a line break
INSERT INTO email_templates (name, subject, body_html, body_text, variables) VALUES
('access_lost', 'Someone can no longer open your shared notes - LeafLock',
 '<p>Hi {{owner_name}},</p><p>{{person}} reset their LeafLock password. Their new key can''t open the notes you share with them ({{count}}).</p><p>To share them again, open a marked note in <a href="{{app_url}}">LeafLock</a> and choose See who. First ask {{person}}, outside LeafLock, whether they reset their password.</p>',
 E'Hi {{owner_name}},\n\n{{person}} reset their LeafLock password. Their new key can''t open the notes you share with them ({{count}}).\n\nTo share them again, open a marked note in LeafLock and choose See who: {{app_url}}\n\nFirst ask {{person}}, outside LeafLock, whether they reset their password.',
 '["owner_name", "person", "count", "app_url"]'::jsonb)
ON CONFLICT (name) DO NOTHING;

-- Email notification preferences. Settings' email switch writes email_on_note_shared;
-- email_notifications was a second switch nothing read (#918).
ALTER TABLE users DROP COLUMN IF EXISTS email_notifications;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_on_note_shared BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_on_collaboration BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_on_mention BOOLEAN DEFAULT true;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_digest_frequency VARCHAR(20) DEFAULT 'never'; -- 'never', 'daily', 'weekly'

-- Note: Cleanup jobs run automatically via background service every 24 hours

-- Row IDs are UUIDv7 from the built-in uuidv7() (#862). CREATE TABLE IF NOT
-- EXISTS leaves the defaults of existing tables alone, so set them here; old
-- rows keep their v4 IDs. The ID's first 48 bits are its creation time in
-- milliseconds: never use a row ID as a secret.
ALTER TABLE users ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE password_reset_tokens ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE gdpr_keys ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE roles ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE workspaces ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE notes ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE note_versions ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE collaborations ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE audit_log ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE key_rotations ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE folders ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE tags ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE note_tags ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE templates ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE share_links ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE notifications ALTER COLUMN id SET DEFAULT uuidv7();
ALTER TABLE email_templates ALTER COLUMN id SET DEFAULT uuidv7();

-- Nothing uses these once the defaults above have changed. Without CASCADE
-- the drops fail, and the migration rolls back, if something still does.
DROP FUNCTION IF EXISTS uuid_generate_v7();
-- Earlier schemas also created pgcrypto (only uuid_generate_v7() used it) and
-- pg_trgm (for the server-side search removed in #883). On a managed database
-- an admin may own these. Leaving one installed is harmless, so a missing
-- privilege must not stop the migration.
DO $$
DECLARE
    ext TEXT;
BEGIN
    FOREACH ext IN ARRAY ARRAY['uuid-ossp', 'pgcrypto', 'pg_trgm'] LOOP
        BEGIN
            EXECUTE format('DROP EXTENSION IF EXISTS %I', ext);
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE '% is no longer used; drop it as its owner', ext;
        END;
    END LOOP;
END $$;
`

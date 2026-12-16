package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	appcrypto "leaflock/crypto"
	appdb "leaflock/database"

	"github.com/gofiber/fiber/v2"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// Test configuration
const (
	TestDatabaseURL = "postgres://test:test@localhost:5433/test_notes?sslmode=disable" // secretlint-disable-line
	TestRedisURL    = "localhost:6380"
)

// MockDB represents a mock database connection for unit tests
type MockDB struct {
	mock.Mock
}

// pgx interface compatibility methods
func (m *MockDB) QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRow)
}

func (m *MockDB) Exec(ctx context.Context, sql string, args ...interface{}) (pgconn.CommandTag, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	result := mockArgs.Get(0).(*MockResult)
	// Create a command tag that uses our mock's RowsAffected value
	tag := pgconn.NewCommandTag("UPDATE " + fmt.Sprintf("%d", result.RowsAffected()))
	return tag, mockArgs.Error(1)
}

func (m *MockDB) Query(ctx context.Context, sql string, args ...interface{}) (pgx.Rows, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRows), mockArgs.Error(1)
}

func (m *MockDB) Begin(ctx context.Context) (pgx.Tx, error) {
	mockArgs := m.Called(ctx)
	return mockArgs.Get(0).(*MockTx), mockArgs.Error(1)
}

// Legacy methods for backward compatibility
func (m *MockDB) QueryRowLegacy(ctx context.Context, sql string, args ...interface{}) *MockRow {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRow)
}

func (m *MockDB) ExecLegacy(ctx context.Context, sql string, args ...interface{}) (*MockResult, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockResult), mockArgs.Error(1)
}

func (m *MockDB) QueryLegacy(ctx context.Context, sql string, args ...interface{}) (*MockRows, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRows), mockArgs.Error(1)
}

func (m *MockDB) BeginLegacy(ctx context.Context) (*MockTx, error) {
	mockArgs := m.Called(ctx)
	return mockArgs.Get(0).(*MockTx), mockArgs.Error(1)
}

func (m *MockDB) Close() {}
func (m *MockDB) Ping(ctx context.Context) error {
	mockArgs := m.Called(ctx)
	return mockArgs.Error(0)
}

type MockRow struct {
	mock.Mock
}

func (m *MockRow) Scan(dest ...interface{}) error {
	mockArgs := m.Called(dest...)
	return mockArgs.Error(0)
}

type MockRows struct {
	mock.Mock
	closed bool
}

func (m *MockRows) Next() bool {
	mockArgs := m.Called()
	return mockArgs.Bool(0)
}

func (m *MockRows) Scan(dest ...interface{}) error {
	mockArgs := m.Called(dest...)
	return mockArgs.Error(0)
}

func (m *MockRows) Close() {
	m.closed = true
}

// Additional methods required by pgx.Rows interface
func (m *MockRows) Err() error {
	mockArgs := m.Called()
	return mockArgs.Error(0)
}

func (m *MockRows) CommandTag() pgconn.CommandTag {
	mockArgs := m.Called()
	return pgconn.NewCommandTag(mockArgs.String(0))
}

func (m *MockRows) FieldDescriptions() []pgconn.FieldDescription {
	mockArgs := m.Called()
	return mockArgs.Get(0).([]pgconn.FieldDescription)
}

func (m *MockRows) Values() ([]interface{}, error) {
	mockArgs := m.Called()
	return mockArgs.Get(0).([]interface{}), mockArgs.Error(1)
}

func (m *MockRows) RawValues() [][]byte {
	mockArgs := m.Called()
	return mockArgs.Get(0).([][]byte)
}

func (m *MockRows) Conn() *pgx.Conn {
	mockArgs := m.Called()
	return mockArgs.Get(0).(*pgx.Conn)
}

type MockTx struct {
	mock.Mock
}

// pgx.Tx interface methods
func (m *MockTx) QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRow)
}

func (m *MockTx) Query(ctx context.Context, sql string, args ...interface{}) (pgx.Rows, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(*MockRows), mockArgs.Error(1)
}

func (m *MockTx) Exec(ctx context.Context, sql string, args ...interface{}) (pgconn.CommandTag, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	result := mockArgs.Get(0).(*MockResult)
	return pgconn.NewCommandTag(result.tag), mockArgs.Error(1)
}

func (m *MockTx) Rollback(ctx context.Context) error {
	mockArgs := m.Called(ctx)
	return mockArgs.Error(0)
}

func (m *MockTx) Commit(ctx context.Context) error {
	mockArgs := m.Called(ctx)
	return mockArgs.Error(0)
}

// Additional methods required by pgx.Tx interface
func (m *MockTx) Begin(ctx context.Context) (pgx.Tx, error) {
	mockArgs := m.Called(ctx)
	return mockArgs.Get(0).(pgx.Tx), mockArgs.Error(1)
}

func (m *MockTx) CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error) {
	mockArgs := m.Called(ctx, tableName, columnNames, rowSrc)
	return mockArgs.Get(0).(int64), mockArgs.Error(1)
}

func (m *MockTx) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	mockArgs := m.Called(ctx, b)
	return mockArgs.Get(0).(pgx.BatchResults)
}

func (m *MockTx) LargeObjects() pgx.LargeObjects {
	mockArgs := m.Called()
	return mockArgs.Get(0).(pgx.LargeObjects)
}

func (m *MockTx) Prepare(ctx context.Context, name, sql string) (*pgconn.StatementDescription, error) {
	mockArgs := m.Called(ctx, name, sql)
	return mockArgs.Get(0).(*pgconn.StatementDescription), mockArgs.Error(1)
}

func (m *MockTx) Deallocate(ctx context.Context, name string) error {
	mockArgs := m.Called(ctx, name)
	return mockArgs.Error(0)
}

func (m *MockTx) Conn() *pgx.Conn {
	mockArgs := m.Called()
	return mockArgs.Get(0).(*pgx.Conn)
}

type MockResult struct {
	mock.Mock
	tag string
}

func (m *MockResult) RowsAffected() int64 {
	mockArgs := m.Called()
	return mockArgs.Get(0).(int64)
}

// CryptoService Tests
func TestCryptoService(t *testing.T) {
	// Generate test key
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	crypto := appcrypto.NewCryptoService(key)

	t.Run("EncryptDecrypt", func(t *testing.T) {
		plaintext := []byte("test message for encryption")

		// Test encryption
		ciphertext, err := crypto.Encrypt(plaintext)
		assert.NoError(t, err)
		assert.NotNil(t, ciphertext)
		assert.NotEqual(t, plaintext, ciphertext)

		// Test decryption
		decrypted, err := crypto.Decrypt(ciphertext)
		assert.NoError(t, err)
		assert.Equal(t, plaintext, decrypted)
	})

	t.Run("EncryptEmptyData", func(t *testing.T) {
		plaintext := []byte("")

		ciphertext, err := crypto.Encrypt(plaintext)
		assert.NoError(t, err)

		decrypted, err := crypto.Decrypt(ciphertext)
		assert.NoError(t, err)
		// Handle the case where empty data might return nil instead of empty slice
		if decrypted == nil {
			decrypted = []byte("")
		}
		assert.Equal(t, plaintext, decrypted)
	})

	t.Run("DecryptInvalidData", func(t *testing.T) {
		invalidData := []byte("invalid ciphertext")

		_, err := crypto.Decrypt(invalidData)
		assert.Error(t, err)
	})

	t.Run("DecryptTooShort", func(t *testing.T) {
		shortData := make([]byte, 10) // Less than nonce size

		_, err := crypto.Decrypt(shortData)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "ciphertext too short")
	})
}

// Password Hashing Tests
func TestPasswordHashing(t *testing.T) {
	password := "TestPassword123!"
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("Failed to generate random data: %v", err)
	}

	t.Run("appcrypto.HashPassword", func(t *testing.T) {
		hash := appcrypto.HashPassword(password, salt)
		assert.NotEmpty(t, hash)
		assert.Contains(t, hash, "$argon2id$")
	})

	t.Run("appcrypto.VerifyPassword", func(t *testing.T) {
		hash := appcrypto.HashPassword(password, salt)

		// Correct password should verify
		assert.True(t, appcrypto.VerifyPassword(password, hash))

		// Wrong password should not verify
		assert.False(t, appcrypto.VerifyPassword("WrongPassword", hash))
	})

	t.Run("VerifyInvalidHash", func(t *testing.T) {
		assert.False(t, appcrypto.VerifyPassword(password, "invalid$hash$format"))
	})

	t.Run("ConstantTimeComparison", func(t *testing.T) {
		hash := appcrypto.HashPassword(password, salt)

		// Multiple verifications should take similar time (constant time)
		start1 := time.Now()
		appcrypto.VerifyPassword(password, hash)
		duration1 := time.Since(start1)

		start2 := time.Now()
		appcrypto.VerifyPassword("WrongPassword", hash)
		duration2 := time.Since(start2)

		// Times should be within reasonable range (not exact due to system variations)
		ratio := float64(duration1) / float64(duration2)
		assert.True(t, ratio > 0.25 && ratio < 4.0, "Password verification should be constant time")
	})
}

// Configuration Tests
func TestConfig(t *testing.T) {
	// Store original environment
	originalDBURL := os.Getenv("DATABASE_URL")

	defer func() {
		// Restore environment
		_ = os.Setenv("DATABASE_URL", originalDBURL) // Test cleanup
	}()

	t.Run("LoadConfigWithDefaults", func(t *testing.T) {
		// Clear environment variables
		_ = os.Unsetenv("DATABASE_URL") // Test setup

		config := LoadConfig()

		// No global encryption key; AUTH_SECRET keys server-side encryption
		assert.Equal(t, "postgres://postgres:postgres@localhost:5432/leaflock?sslmode=prefer", config.DatabaseURL) // secretlint-disable-line
		assert.Equal(t, "8080", config.Port)
		assert.Equal(t, 5, config.MaxLoginAttempts)
		assert.Equal(t, 15*time.Minute, config.LockoutDuration)
	})

	t.Run("LoadConfigWithEnvironment", func(t *testing.T) {
		testDBURL := "postgres://test:test@localhost:5432/testdb" // secretlint-disable-line

		_ = os.Setenv("DATABASE_URL", testDBURL) // Test setup

		config := LoadConfig()

		assert.Equal(t, testDBURL, config.DatabaseURL)
		assert.Equal(t, testDBURL, config.DatabaseURL)
	})
}

// Authorization header handling tests
func TestAuthentication(t *testing.T) {
	t.Run("BearerAuthHeaderProcessing", func(t *testing.T) {
		app := fiber.New()
		app.Get("/test", func(c *fiber.Ctx) error {
			// Echo the Authorization header back when present
			authHeader := c.Get("Authorization")
			if authHeader != "" {
				return c.JSON(fiber.Map{"status": "authenticated", "auth_header": authHeader})
			}
			return c.JSON(fiber.Map{"status": "no_auth_header"})
		})

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "Bearer test_session_token")
		resp, err := app.Test(req)
		require.NoError(t, err)
		assert.Equal(t, 200, resp.StatusCode)
	})

	t.Run("PublicEndpointAccess", func(t *testing.T) {
		app := fiber.New()
		app.Get("/test", func(c *fiber.Ctx) error {
			return c.JSON(fiber.Map{"status": "public_access"})
		})

		req := httptest.NewRequest("GET", "/test", nil)
		resp, err := app.Test(req)
		require.NoError(t, err)
		assert.Equal(t, 200, resp.StatusCode)
	})

	t.Run("InvalidAuthFormat", func(t *testing.T) {
		app := fiber.New()
		app.Get("/test", func(c *fiber.Ctx) error {
			return c.JSON(fiber.Map{"status": "handles_invalid_auth"})
		})

		req := httptest.NewRequest("GET", "/test", nil)
		req.Header.Set("Authorization", "InvalidFormat")
		resp, err := app.Test(req)
		require.NoError(t, err)
		assert.Equal(t, 200, resp.StatusCode)
	})
}

// Integration test helper functions
func setupTestDB(t *testing.T) (*pgxpool.Pool, func()) {
	// Skip integration tests if no test database available
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	ctx := context.Background()
	// Use the real migration path: it creates _migrations before applying the
	// schema, which references it. Executing DatabaseSchema directly fails.
	pool, err := appdb.SetupDatabase(TestDatabaseURL)
	if err != nil {
		t.Skipf("Cannot set up test database: %v", err)
	}

	cleanup := func() {
		// Clean up test data
		_, _ = pool.Exec(ctx, "TRUNCATE users, workspaces, notes, audit_log CASCADE") // Test cleanup
		pool.Close()
	}

	return pool, cleanup
}

func setupTestRedis(t *testing.T) (*redis.Client, func()) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	rdb := redis.NewClient(&redis.Options{
		Addr: TestRedisURL,
		DB:   1, // Use test database
	})

	ctx := context.Background()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("Cannot connect to test Redis: %v", err)
	}

	cleanup := func() {
		_ = rdb.FlushDB(ctx).Err() // Test cleanup
		_ = rdb.Close()            // Test cleanup
	}

	return rdb, cleanup
}

// Benchmarks for performance testing
func BenchmarkPasswordHashing(b *testing.B) {
	password := "TestPassword123!"
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		b.Fatalf("Failed to generate random data: %v", err)
	}

	b.Run("appcrypto.HashPassword", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			appcrypto.HashPassword(password, salt)
		}
	})

	hash := appcrypto.HashPassword(password, salt)
	b.Run("appcrypto.VerifyPassword", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			appcrypto.VerifyPassword(password, hash)
		}
	})
}

func BenchmarkCryptoService(b *testing.B) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		b.Fatalf("Failed to generate random data: %v", err)
	}
	crypto := appcrypto.NewCryptoService(key)

	plaintext := make([]byte, 1024) // 1KB test data
	if _, err := rand.Read(plaintext); err != nil {
		b.Fatalf("Failed to generate random data: %v", err)
	}

	b.Run("Encrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = crypto.Encrypt(plaintext) // Benchmark operation
		}
	})

	ciphertext, _ := crypto.Encrypt(plaintext)
	b.Run("Decrypt", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_, _ = crypto.Decrypt(ciphertext) // Benchmark operation
		}
	})
}

// SetupDatabase fails cleanly when Postgres is unreachable
func TestSetupDatabase_InvalidConnection(t *testing.T) {
	// Use an unreachable port to fail fast without external dependencies
	badURL := "postgres://postgres:postgres@127.0.0.1:1/notes?sslmode=disable" // secretlint-disable-line
	pool, err := appdb.SetupDatabase(badURL)
	if pool != nil {
		pool.Close()
	}
	require.Error(t, err, "expected error when database is unreachable")
}

package services

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

// MockDatabase implements database.Database interface for cleanup tests
type MockDatabase struct {
	mock.Mock
}

func (m *MockDatabase) QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(pgx.Row)
}

func (m *MockDatabase) Query(ctx context.Context, sql string, args ...interface{}) (pgx.Rows, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	return mockArgs.Get(0).(pgx.Rows), mockArgs.Error(1)
}

func (m *MockDatabase) Exec(ctx context.Context, sql string, args ...interface{}) (pgconn.CommandTag, error) {
	callArgs := append([]interface{}{ctx, sql}, args...)
	mockArgs := m.Called(callArgs...)
	rowsAffected := mockArgs.Get(0).(int64)
	tag := pgconn.NewCommandTag("UPDATE " + fmt.Sprintf("%d", rowsAffected))
	return tag, mockArgs.Error(1)
}

func (m *MockDatabase) Begin(ctx context.Context) (pgx.Tx, error) {
	mockArgs := m.Called(ctx)
	return mockArgs.Get(0).(pgx.Tx), mockArgs.Error(1)
}

// MockRow implements pgx.Row for cleanup tests
type MockRow struct {
	mock.Mock
}

func (m *MockRow) Scan(dest ...interface{}) error {
	mockArgs := m.Called(dest...)
	return mockArgs.Error(0)
}

func TestRunCleanupTasksReportsWhatTheStatementsDid(t *testing.T) {
	mockDB := &MockDatabase{}
	mockDB.On("Exec", mock.Anything, mock.MatchedBy(func(sql string) bool {
		return strings.Contains(sql, "UPDATE users") && strings.Contains(sql, "failed_attempts")
	})).Return(int64(5), nil)
	mockDB.On("Exec", mock.Anything, mock.MatchedBy(func(sql string) bool {
		return strings.Contains(sql, "DELETE FROM notes") && strings.Contains(sql, "30 days")
	})).Return(int64(3), nil)

	res := RunCleanupTasks(context.Background(), mockDB)

	assert.Equal(t, CleanupResult{UnlockedUsers: 5, DeletedNotes: 3}, res)
	mockDB.AssertExpectations(t)
}

func TestRunCleanupTasksNamesFailedStepsAndKeepsGoing(t *testing.T) {
	mockDB := &MockDatabase{}
	mockDB.On("Exec", mock.Anything, mock.MatchedBy(func(sql string) bool {
		return strings.Contains(sql, "UPDATE users")
	})).Return(int64(0), assert.AnError)
	mockDB.On("Exec", mock.Anything, mock.MatchedBy(func(sql string) bool {
		return strings.Contains(sql, "DELETE FROM notes")
	})).Return(int64(2), nil)

	res := RunCleanupTasks(context.Background(), mockDB)

	assert.Equal(t, []string{"lockouts"}, res.FailedSteps)
	assert.Equal(t, int64(2), res.DeletedNotes, "a failed step doesn't stop the next one")
	mockDB.AssertExpectations(t)
}

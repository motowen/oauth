package jwt

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestJWTManager_GenerateAndValidate(t *testing.T) {
	manager := NewJWTManager("test-secret-key", 1*time.Hour)

	// Generate token
	token, expiresAt, err := manager.GenerateToken("client-123", "test-service")
	assert.NoError(t, err)
	assert.NotEmpty(t, token)
	assert.True(t, expiresAt.After(time.Now()))

	// Validate token
	claims, err := manager.ValidateToken(token)
	assert.NoError(t, err)
	assert.NotNil(t, claims)
	assert.Equal(t, "client-123", claims.ClientID)
	assert.Equal(t, "test-service", claims.ClientName)
}

func TestJWTManager_ExpiredToken(t *testing.T) {
	manager := NewJWTManager("test-secret-key", -1*time.Hour) // Negative duration = already expired

	token, _, err := manager.GenerateToken("client-123", "test-service")
	assert.NoError(t, err)

	// Validate should fail
	claims, err := manager.ValidateToken(token)
	assert.Error(t, err)
	assert.Nil(t, claims)
}

func TestJWTManager_InvalidToken(t *testing.T) {
	manager := NewJWTManager("test-secret-key", 1*time.Hour)

	claims, err := manager.ValidateToken("invalid-token")
	assert.Error(t, err)
	assert.Nil(t, claims)
}

func TestJWTManager_WrongSecret(t *testing.T) {
	manager1 := NewJWTManager("secret-1", 1*time.Hour)
	manager2 := NewJWTManager("secret-2", 1*time.Hour)

	// Generate with manager1
	token, _, err := manager1.GenerateToken("client-123", "test-service")
	assert.NoError(t, err)

	// Validate with manager2 should fail
	claims, err := manager2.ValidateToken(token)
	assert.Error(t, err)
	assert.Nil(t, claims)
}

func TestHashToken(t *testing.T) {
	token := "test-token-123"
	hash1 := HashToken(token)
	hash2 := HashToken(token)

	assert.NotEmpty(t, hash1)
	assert.Equal(t, hash1, hash2) // Same input = same hash
	assert.Len(t, hash1, 64)      // SHA256 hex = 64 chars

	// Different tokens = different hashes
	hash3 := HashToken("different-token")
	assert.NotEqual(t, hash1, hash3)
}

func TestJWTManager_GetExpiration(t *testing.T) {
	expiration := 2 * time.Hour
	manager := NewJWTManager("test-secret", expiration)

	assert.Equal(t, expiration, manager.GetExpiration())
}

package repository

import (
	"context"

	"github.com/internal/oauth/internal/model"
)

// ClientRepository defines the interface for client data operations
type ClientRepository interface {
	// Create creates a new client
	Create(ctx context.Context, client *model.Client) error
	// GetByID retrieves a client by ID
	GetByID(ctx context.Context, id string) (*model.Client, error)
	// GetByName retrieves a client by name
	GetByName(ctx context.Context, name string) (*model.Client, error)
	// Update updates an existing client
	Update(ctx context.Context, client *model.Client) error
	// Delete deletes a client by ID
	Delete(ctx context.Context, id string) error
	// List retrieves all clients with pagination
	List(ctx context.Context, offset, limit int) ([]*model.Client, int64, error)
}

// TokenRepository defines the interface for token revocation operations
type TokenRepository interface {
	// Revoke stores a revoked token
	Revoke(ctx context.Context, token *model.RevokedToken) error
	// IsRevoked checks if a token has been revoked
	IsRevoked(ctx context.Context, tokenHash string) (bool, error)
	// CleanupExpired removes expired revoked tokens
	CleanupExpired(ctx context.Context) (int64, error)
}

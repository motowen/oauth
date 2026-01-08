package service

import (
	"context"

	"github.com/internal/oauth/internal/model"
)

// AuthService defines the interface for authentication operations
type AuthService interface {
	// Client management
	RegisterClient(ctx context.Context, req *model.CreateClientRequest) (*model.CreateClientResponse, error)
	GetClient(ctx context.Context, id string) (*model.ClientResponse, error)
	ListClients(ctx context.Context, offset, limit int) ([]*model.ClientResponse, int64, error)
	UpdateClient(ctx context.Context, id string, req *model.UpdateClientRequest) (*model.ClientResponse, error)
	DeleteClient(ctx context.Context, id string) error
	RefreshClientSecret(ctx context.Context, id string) (*model.RefreshSecretResponse, error)

	// Token operations
	GenerateToken(ctx context.Context, req *model.TokenRequest) (*model.TokenResponse, error)
	ValidateToken(ctx context.Context, token string) (*model.ValidateTokenResponse, error)
	RevokeToken(ctx context.Context, token string) error
}

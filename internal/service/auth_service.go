package service

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/internal/oauth/internal/model"
	"github.com/internal/oauth/internal/repository"
	"github.com/internal/oauth/pkg/jwt"
	"golang.org/x/crypto/bcrypt"
)

// authService implements AuthService
type authService struct {
	clientRepo repository.ClientRepository
	tokenRepo  repository.TokenRepository
	jwtManager *jwt.JWTManager
}

// NewAuthService creates a new AuthService instance
func NewAuthService(
	clientRepo repository.ClientRepository,
	tokenRepo repository.TokenRepository,
	jwtManager *jwt.JWTManager,
) AuthService {
	return &authService{
		clientRepo: clientRepo,
		tokenRepo:  tokenRepo,
		jwtManager: jwtManager,
	}
}

// RegisterClient registers a new client and returns the generated secret
func (s *authService) RegisterClient(ctx context.Context, req *model.CreateClientRequest) (*model.CreateClientResponse, error) {
	// Generate client ID and secret
	clientID := uuid.New().String()
	clientSecret := uuid.New().String()

	// Hash the secret
	secretHash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	client := &model.Client{
		ID:          clientID,
		Name:        req.Name,
		SecretHash:  string(secretHash),
		Description: req.Description,
		IsActive:    true,
		CreatedAt:   now,
		UpdatedAt:   now,
	}

	if err := s.clientRepo.Create(ctx, client); err != nil {
		return nil, err
	}

	return &model.CreateClientResponse{
		ID:           client.ID,
		Name:         client.Name,
		Description:  client.Description,
		ClientSecret: clientSecret,
		IsActive:     client.IsActive,
		CreatedAt:    client.CreatedAt,
	}, nil
}

// GetClient retrieves a client by ID
func (s *authService) GetClient(ctx context.Context, id string) (*model.ClientResponse, error) {
	client, err := s.clientRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	return toClientResponse(client), nil
}

// ListClients retrieves all clients with pagination
func (s *authService) ListClients(ctx context.Context, offset, limit int) ([]*model.ClientResponse, int64, error) {
	clients, total, err := s.clientRepo.List(ctx, offset, limit)
	if err != nil {
		return nil, 0, err
	}

	responses := make([]*model.ClientResponse, len(clients))
	for i, client := range clients {
		responses[i] = toClientResponse(client)
	}

	return responses, total, nil
}

// UpdateClient updates an existing client
func (s *authService) UpdateClient(ctx context.Context, id string, req *model.UpdateClientRequest) (*model.ClientResponse, error) {
	client, err := s.clientRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if req.Name != nil {
		client.Name = *req.Name
	}
	if req.Description != nil {
		client.Description = *req.Description
	}
	if req.IsActive != nil {
		client.IsActive = *req.IsActive
	}
	client.UpdatedAt = time.Now()

	if err := s.clientRepo.Update(ctx, client); err != nil {
		return nil, err
	}

	return toClientResponse(client), nil
}

// DeleteClient deletes a client
func (s *authService) DeleteClient(ctx context.Context, id string) error {
	return s.clientRepo.Delete(ctx, id)
}

// RefreshClientSecret generates a new secret for a client
func (s *authService) RefreshClientSecret(ctx context.Context, id string) (*model.RefreshSecretResponse, error) {
	client, err := s.clientRepo.GetByID(ctx, id)
	if err != nil {
		return nil, err
	}

	// Generate new secret
	clientSecret := uuid.New().String()
	secretHash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}

	client.SecretHash = string(secretHash)
	client.UpdatedAt = time.Now()

	if err := s.clientRepo.Update(ctx, client); err != nil {
		return nil, err
	}

	return &model.RefreshSecretResponse{
		ClientID:     client.ID,
		ClientSecret: clientSecret,
	}, nil
}

// GenerateToken generates an access token for a client
func (s *authService) GenerateToken(ctx context.Context, req *model.TokenRequest) (*model.TokenResponse, error) {
	// Get client
	client, err := s.clientRepo.GetByID(ctx, req.ClientID)
	if err != nil {
		return nil, model.ErrInvalidCredentials
	}

	// Check if client is active
	if !client.IsActive {
		return nil, model.ErrClientInactive
	}

	// Verify secret
	if err := bcrypt.CompareHashAndPassword([]byte(client.SecretHash), []byte(req.ClientSecret)); err != nil {
		return nil, model.ErrInvalidCredentials
	}

	// Generate token
	token, expiresAt, err := s.jwtManager.GenerateToken(client.ID, client.Name)
	if err != nil {
		return nil, err
	}

	return &model.TokenResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   int64(time.Until(expiresAt).Seconds()),
	}, nil
}

// ValidateToken validates a token and returns client information
func (s *authService) ValidateToken(ctx context.Context, token string) (*model.ValidateTokenResponse, error) {
	// Validate JWT
	claims, err := s.jwtManager.ValidateToken(token)
	if err != nil {
		return &model.ValidateTokenResponse{Valid: false}, nil
	}

	// Check if token is revoked
	tokenHash := jwt.HashToken(token)
	revoked, err := s.tokenRepo.IsRevoked(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	if revoked {
		return &model.ValidateTokenResponse{Valid: false}, nil
	}

	return &model.ValidateTokenResponse{
		Valid:      true,
		ClientID:   claims.ClientID,
		ClientName: claims.ClientName,
		ExpiresAt:  claims.ExpiresAt.Unix(),
	}, nil
}

// RevokeToken revokes a token
func (s *authService) RevokeToken(ctx context.Context, token string) error {
	// Validate token first to get expiry time
	claims, err := s.jwtManager.ValidateToken(token)
	if err != nil {
		return err
	}

	revokedToken := &model.RevokedToken{
		ID:        uuid.New().String(),
		TokenHash: jwt.HashToken(token),
		ClientID:  claims.ClientID,
		ExpiresAt: claims.ExpiresAt.Time,
		RevokedAt: time.Now(),
	}

	return s.tokenRepo.Revoke(ctx, revokedToken)
}

// toClientResponse converts a Client to ClientResponse
func toClientResponse(client *model.Client) *model.ClientResponse {
	return &model.ClientResponse{
		ID:          client.ID,
		Name:        client.Name,
		Description: client.Description,
		IsActive:    client.IsActive,
		CreatedAt:   client.CreatedAt,
		UpdatedAt:   client.UpdatedAt,
	}
}

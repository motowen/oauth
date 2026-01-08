package service

import (
	"context"
	"testing"
	"time"

	"github.com/internal/oauth/internal/mocks"
	"github.com/internal/oauth/internal/model"
	"github.com/internal/oauth/pkg/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"golang.org/x/crypto/bcrypt"
)

func setupAuthService() (*authService, *mocks.MockClientRepository, *mocks.MockTokenRepository) {
	clientRepo := new(mocks.MockClientRepository)
	tokenRepo := new(mocks.MockTokenRepository)
	jwtManager := jwt.NewJWTManager("test-secret-key", 1*time.Hour)

	svc := &authService{
		clientRepo: clientRepo,
		tokenRepo:  tokenRepo,
		jwtManager: jwtManager,
	}

	return svc, clientRepo, tokenRepo
}

func TestRegisterClient_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	req := &model.CreateClientRequest{
		Name:        "test-service",
		Description: "Test service description",
	}

	clientRepo.On("Create", ctx, mock.AnythingOfType("*model.Client")).Return(nil)

	resp, err := svc.RegisterClient(ctx, req)

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.Equal(t, "test-service", resp.Name)
	assert.Equal(t, "Test service description", resp.Description)
	assert.NotEmpty(t, resp.ID)
	assert.NotEmpty(t, resp.ClientSecret)
	assert.True(t, resp.IsActive)
	clientRepo.AssertExpectations(t)
}

func TestRegisterClient_AlreadyExists(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	req := &model.CreateClientRequest{
		Name: "existing-service",
	}

	clientRepo.On("Create", ctx, mock.AnythingOfType("*model.Client")).Return(model.ErrClientAlreadyExists)

	resp, err := svc.RegisterClient(ctx, req)

	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, model.ErrClientAlreadyExists, err)
	clientRepo.AssertExpectations(t)
}

func TestGetClient_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	client := &model.Client{
		ID:          "client-123",
		Name:        "test-service",
		Description: "Test description",
		IsActive:    true,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	resp, err := svc.GetClient(ctx, "client-123")

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.Equal(t, "client-123", resp.ID)
	assert.Equal(t, "test-service", resp.Name)
	clientRepo.AssertExpectations(t)
}

func TestGetClient_NotFound(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	clientRepo.On("GetByID", ctx, "nonexistent").Return(nil, model.ErrClientNotFound)

	resp, err := svc.GetClient(ctx, "nonexistent")

	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, model.ErrClientNotFound, err)
	clientRepo.AssertExpectations(t)
}

func TestListClients_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	clients := []*model.Client{
		{ID: "client-1", Name: "service-1"},
		{ID: "client-2", Name: "service-2"},
	}

	clientRepo.On("List", ctx, 0, 20).Return(clients, int64(2), nil)

	resp, total, err := svc.ListClients(ctx, 0, 20)

	assert.NoError(t, err)
	assert.Len(t, resp, 2)
	assert.Equal(t, int64(2), total)
	clientRepo.AssertExpectations(t)
}

func TestUpdateClient_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	existingClient := &model.Client{
		ID:          "client-123",
		Name:        "old-name",
		Description: "old description",
		IsActive:    true,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	newName := "new-name"
	req := &model.UpdateClientRequest{
		Name: &newName,
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(existingClient, nil)
	clientRepo.On("Update", ctx, mock.AnythingOfType("*model.Client")).Return(nil)

	resp, err := svc.UpdateClient(ctx, "client-123", req)

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.Equal(t, "new-name", resp.Name)
	clientRepo.AssertExpectations(t)
}

func TestDeleteClient_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	clientRepo.On("Delete", ctx, "client-123").Return(nil)

	err := svc.DeleteClient(ctx, "client-123")

	assert.NoError(t, err)
	clientRepo.AssertExpectations(t)
}

func TestDeleteClient_NotFound(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	clientRepo.On("Delete", ctx, "nonexistent").Return(model.ErrClientNotFound)

	err := svc.DeleteClient(ctx, "nonexistent")

	assert.Error(t, err)
	assert.Equal(t, model.ErrClientNotFound, err)
	clientRepo.AssertExpectations(t)
}

func TestRefreshClientSecret_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	existingClient := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: "old-hash",
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(existingClient, nil)
	clientRepo.On("Update", ctx, mock.AnythingOfType("*model.Client")).Return(nil)

	resp, err := svc.RefreshClientSecret(ctx, "client-123")

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.Equal(t, "client-123", resp.ClientID)
	assert.NotEmpty(t, resp.ClientSecret)
	clientRepo.AssertExpectations(t)
}

func TestGenerateToken_Success(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	secret := "valid-secret"
	secretHash, _ := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   true,
	}

	req := &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: secret,
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	resp, err := svc.GenerateToken(ctx, req)

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.NotEmpty(t, resp.AccessToken)
	assert.Equal(t, "Bearer", resp.TokenType)
	assert.Greater(t, resp.ExpiresIn, int64(0))
	clientRepo.AssertExpectations(t)
}

func TestGenerateToken_InvalidCredentials(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	secretHash, _ := bcrypt.GenerateFromPassword([]byte("correct-secret"), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   true,
	}

	req := &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: "wrong-secret",
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	resp, err := svc.GenerateToken(ctx, req)

	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, model.ErrInvalidCredentials, err)
	clientRepo.AssertExpectations(t)
}

func TestGenerateToken_ClientInactive(t *testing.T) {
	svc, clientRepo, _ := setupAuthService()
	ctx := context.Background()

	secretHash, _ := bcrypt.GenerateFromPassword([]byte("valid-secret"), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   false, // Inactive
	}

	req := &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: "valid-secret",
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	resp, err := svc.GenerateToken(ctx, req)

	assert.Error(t, err)
	assert.Nil(t, resp)
	assert.Equal(t, model.ErrClientInactive, err)
	clientRepo.AssertExpectations(t)
}

func TestValidateToken_Success(t *testing.T) {
	svc, clientRepo, tokenRepo := setupAuthService()
	ctx := context.Background()

	// First generate a token
	secret := "valid-secret"
	secretHash, _ := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   true,
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	tokenResp, _ := svc.GenerateToken(ctx, &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: secret,
	})

	// Now validate it
	tokenRepo.On("IsRevoked", ctx, mock.AnythingOfType("string")).Return(false, nil)

	resp, err := svc.ValidateToken(ctx, tokenResp.AccessToken)

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.True(t, resp.Valid)
	assert.Equal(t, "client-123", resp.ClientID)
	assert.Equal(t, "test-service", resp.ClientName)
	tokenRepo.AssertExpectations(t)
}

func TestValidateToken_Revoked(t *testing.T) {
	svc, clientRepo, tokenRepo := setupAuthService()
	ctx := context.Background()

	// Generate a token
	secret := "valid-secret"
	secretHash, _ := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   true,
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	tokenResp, _ := svc.GenerateToken(ctx, &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: secret,
	})

	// Token is revoked
	tokenRepo.On("IsRevoked", ctx, mock.AnythingOfType("string")).Return(true, nil)

	resp, err := svc.ValidateToken(ctx, tokenResp.AccessToken)

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.False(t, resp.Valid)
	tokenRepo.AssertExpectations(t)
}

func TestValidateToken_Invalid(t *testing.T) {
	svc, _, _ := setupAuthService()
	ctx := context.Background()

	resp, err := svc.ValidateToken(ctx, "invalid-token")

	assert.NoError(t, err)
	assert.NotNil(t, resp)
	assert.False(t, resp.Valid)
}

func TestRevokeToken_Success(t *testing.T) {
	svc, clientRepo, tokenRepo := setupAuthService()
	ctx := context.Background()

	// Generate a token first
	secret := "valid-secret"
	secretHash, _ := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.DefaultCost)

	client := &model.Client{
		ID:         "client-123",
		Name:       "test-service",
		SecretHash: string(secretHash),
		IsActive:   true,
	}

	clientRepo.On("GetByID", ctx, "client-123").Return(client, nil)

	tokenResp, _ := svc.GenerateToken(ctx, &model.TokenRequest{
		ClientID:     "client-123",
		ClientSecret: secret,
	})

	// Revoke it
	tokenRepo.On("Revoke", ctx, mock.AnythingOfType("*model.RevokedToken")).Return(nil)

	err := svc.RevokeToken(ctx, tokenResp.AccessToken)

	assert.NoError(t, err)
	tokenRepo.AssertExpectations(t)
}

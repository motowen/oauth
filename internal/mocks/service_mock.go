package mocks

import (
	"context"

	"github.com/internal/oauth/internal/model"
	"github.com/stretchr/testify/mock"
)

// MockAuthService is a mock implementation of AuthService
type MockAuthService struct {
	mock.Mock
}

func (m *MockAuthService) RegisterClient(ctx context.Context, req *model.CreateClientRequest) (*model.CreateClientResponse, error) {
	args := m.Called(ctx, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.CreateClientResponse), args.Error(1)
}

func (m *MockAuthService) GetClient(ctx context.Context, id string) (*model.ClientResponse, error) {
	args := m.Called(ctx, id)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.ClientResponse), args.Error(1)
}

func (m *MockAuthService) ListClients(ctx context.Context, offset, limit int) ([]*model.ClientResponse, int64, error) {
	args := m.Called(ctx, offset, limit)
	if args.Get(0) == nil {
		return nil, args.Get(1).(int64), args.Error(2)
	}
	return args.Get(0).([]*model.ClientResponse), args.Get(1).(int64), args.Error(2)
}

func (m *MockAuthService) UpdateClient(ctx context.Context, id string, req *model.UpdateClientRequest) (*model.ClientResponse, error) {
	args := m.Called(ctx, id, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.ClientResponse), args.Error(1)
}

func (m *MockAuthService) DeleteClient(ctx context.Context, id string) error {
	args := m.Called(ctx, id)
	return args.Error(0)
}

func (m *MockAuthService) RefreshClientSecret(ctx context.Context, id string) (*model.RefreshSecretResponse, error) {
	args := m.Called(ctx, id)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.RefreshSecretResponse), args.Error(1)
}

func (m *MockAuthService) GenerateToken(ctx context.Context, req *model.TokenRequest) (*model.TokenResponse, error) {
	args := m.Called(ctx, req)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.TokenResponse), args.Error(1)
}

func (m *MockAuthService) ValidateToken(ctx context.Context, token string) (*model.ValidateTokenResponse, error) {
	args := m.Called(ctx, token)
	if args.Get(0) == nil {
		return nil, args.Error(1)
	}
	return args.Get(0).(*model.ValidateTokenResponse), args.Error(1)
}

func (m *MockAuthService) RevokeToken(ctx context.Context, token string) error {
	args := m.Called(ctx, token)
	return args.Error(0)
}

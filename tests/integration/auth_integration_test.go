//go:build integration
// +build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/internal/oauth/internal/config"
	"github.com/internal/oauth/internal/handler"
	"github.com/internal/oauth/internal/model"
	"github.com/internal/oauth/internal/repository"
	"github.com/internal/oauth/internal/router"
	"github.com/internal/oauth/internal/service"
	"github.com/internal/oauth/pkg/jwt"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type IntegrationTestSuite struct {
	suite.Suite
	app         *echo.Echo
	client      *mongo.Client
	db          *mongo.Database
	authService service.AuthService
}

func (s *IntegrationTestSuite) SetupSuite() {
	cfg := config.Load()

	// Connect to MongoDB
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(cfg.MongoURI))
	s.Require().NoError(err)
	s.client = client

	// Use a test database
	s.db = client.Database("oauth_test")

	// Initialize repositories
	clientRepo := repository.NewMongoClientRepository(s.db)
	tokenRepo := repository.NewMongoTokenRepository(s.db)

	// Ensure indexes
	_ = clientRepo.EnsureIndexes(ctx)
	_ = tokenRepo.EnsureIndexes(ctx)

	// Initialize JWT manager
	jwtManager := jwt.NewJWTManager(cfg.JWTSecret, cfg.TokenExpiration)

	// Initialize service
	s.authService = service.NewAuthService(clientRepo, tokenRepo, jwtManager)

	// Initialize handler
	authHandler := handler.NewAuthHandler(s.authService)

	// Setup Echo
	s.app = echo.New()
	router.Setup(s.app, authHandler, s.authService)
}

func (s *IntegrationTestSuite) TearDownSuite() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Drop test database
	_ = s.db.Drop(ctx)

	// Disconnect
	_ = s.client.Disconnect(ctx)
}

func (s *IntegrationTestSuite) TearDownTest() {
	ctx := context.Background()
	// Clean collections after each test
	_ = s.db.Collection("clients").Drop(ctx)
	_ = s.db.Collection("revoked_tokens").Drop(ctx)
}

func (s *IntegrationTestSuite) TestFullClientLifecycle() {
	// 1. Register a new client
	createReq := model.CreateClientRequest{
		Name:        "test-service",
		Description: "Integration test service",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/admin/clients", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusCreated, rec.Code)

	var createResp model.CreateClientResponse
	json.Unmarshal(rec.Body.Bytes(), &createResp)
	assert.NotEmpty(s.T(), createResp.ID)
	assert.NotEmpty(s.T(), createResp.ClientSecret)
	assert.Equal(s.T(), "test-service", createResp.Name)

	clientID := createResp.ID
	clientSecret := createResp.ClientSecret

	// 2. Get the client
	req = httptest.NewRequest(http.MethodGet, "/admin/clients/"+clientID, nil)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var getResp model.ClientResponse
	json.Unmarshal(rec.Body.Bytes(), &getResp)
	assert.Equal(s.T(), clientID, getResp.ID)
	assert.Equal(s.T(), "test-service", getResp.Name)

	// 3. Update the client
	newName := "updated-service"
	updateReq := model.UpdateClientRequest{Name: &newName}
	body, _ = json.Marshal(updateReq)

	req = httptest.NewRequest(http.MethodPut, "/admin/clients/"+clientID, bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var updateResp model.ClientResponse
	json.Unmarshal(rec.Body.Bytes(), &updateResp)
	assert.Equal(s.T(), "updated-service", updateResp.Name)

	// 4. Generate a token
	tokenReq := model.TokenRequest{
		ClientID:     clientID,
		ClientSecret: clientSecret,
	}
	body, _ = json.Marshal(tokenReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var tokenResp model.TokenResponse
	json.Unmarshal(rec.Body.Bytes(), &tokenResp)
	assert.NotEmpty(s.T(), tokenResp.AccessToken)
	assert.Equal(s.T(), "Bearer", tokenResp.TokenType)

	accessToken := tokenResp.AccessToken

	// 5. Access protected endpoint
	req = httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	// 6. Validate the token
	validateReq := model.ValidateTokenRequest{Token: accessToken}
	body, _ = json.Marshal(validateReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token/validate", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var validateResp model.ValidateTokenResponse
	json.Unmarshal(rec.Body.Bytes(), &validateResp)
	assert.True(s.T(), validateResp.Valid)
	assert.Equal(s.T(), clientID, validateResp.ClientID)

	// 7. Revoke the token
	revokeReq := model.RevokeTokenRequest{Token: accessToken}
	body, _ = json.Marshal(revokeReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token/revoke", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusNoContent, rec.Code)

	// 8. Verify token is revoked
	req = httptest.NewRequest(http.MethodPost, "/auth/token/validate", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	// Re-marshal validateReq for the revoked token check
	body, _ = json.Marshal(validateReq)
	req = httptest.NewRequest(http.MethodPost, "/auth/token/validate", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	json.Unmarshal(rec.Body.Bytes(), &validateResp)
	assert.False(s.T(), validateResp.Valid)

	// 9. Access protected endpoint with revoked token
	req = httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusUnauthorized, rec.Code)

	// 10. Delete the client
	req = httptest.NewRequest(http.MethodDelete, "/admin/clients/"+clientID, nil)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusNoContent, rec.Code)

	// 11. Verify client is deleted
	req = httptest.NewRequest(http.MethodGet, "/admin/clients/"+clientID, nil)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusNotFound, rec.Code)
}

func (s *IntegrationTestSuite) TestInvalidCredentials() {
	// Create a client first
	createReq := model.CreateClientRequest{
		Name: "auth-test-service",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/admin/clients", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	var createResp model.CreateClientResponse
	json.Unmarshal(rec.Body.Bytes(), &createResp)

	// Try with wrong secret
	tokenReq := model.TokenRequest{
		ClientID:     createResp.ID,
		ClientSecret: "wrong-secret",
	}
	body, _ = json.Marshal(tokenReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusUnauthorized, rec.Code)
}

func (s *IntegrationTestSuite) TestRefreshClientSecret() {
	// Create a client
	createReq := model.CreateClientRequest{
		Name: "secret-refresh-test",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/admin/clients", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	var createResp model.CreateClientResponse
	json.Unmarshal(rec.Body.Bytes(), &createResp)

	oldSecret := createResp.ClientSecret

	// Refresh secret
	req = httptest.NewRequest(http.MethodPost, "/admin/clients/"+createResp.ID+"/secret", nil)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var refreshResp model.RefreshSecretResponse
	json.Unmarshal(rec.Body.Bytes(), &refreshResp)
	assert.NotEqual(s.T(), oldSecret, refreshResp.ClientSecret)

	// Old secret should fail
	tokenReq := model.TokenRequest{
		ClientID:     createResp.ID,
		ClientSecret: oldSecret,
	}
	body, _ = json.Marshal(tokenReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusUnauthorized, rec.Code)

	// New secret should work
	tokenReq.ClientSecret = refreshResp.ClientSecret
	body, _ = json.Marshal(tokenReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)
}

func (s *IntegrationTestSuite) TestListClients() {
	// Create multiple clients
	for i := 0; i < 5; i++ {
		createReq := model.CreateClientRequest{
			Name: "list-test-service-" + string(rune('A'+i)),
		}
		body, _ := json.Marshal(createReq)

		req := httptest.NewRequest(http.MethodPost, "/admin/clients", bytes.NewReader(body))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		s.app.ServeHTTP(rec, req)
	}

	// List with pagination
	req := httptest.NewRequest(http.MethodGet, "/admin/clients?offset=0&limit=3", nil)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var resp map[string]interface{}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	assert.Equal(s.T(), float64(5), resp["total"])
	assert.Len(s.T(), resp["data"], 3)
}

func (s *IntegrationTestSuite) TestInactiveClient() {
	// Create a client
	createReq := model.CreateClientRequest{
		Name: "inactive-test-service",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/admin/clients", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	var createResp model.CreateClientResponse
	json.Unmarshal(rec.Body.Bytes(), &createResp)

	// Deactivate the client
	isActive := false
	updateReq := model.UpdateClientRequest{IsActive: &isActive}
	body, _ = json.Marshal(updateReq)

	req = httptest.NewRequest(http.MethodPut, "/admin/clients/"+createResp.ID, bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	// Try to get token
	tokenReq := model.TokenRequest{
		ClientID:     createResp.ID,
		ClientSecret: createResp.ClientSecret,
	}
	body, _ = json.Marshal(tokenReq)

	req = httptest.NewRequest(http.MethodPost, "/auth/token", bytes.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec = httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusForbidden, rec.Code)
}

func (s *IntegrationTestSuite) TestHealthCheck() {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	s.app.ServeHTTP(rec, req)

	assert.Equal(s.T(), http.StatusOK, rec.Code)

	var resp map[string]string
	json.Unmarshal(rec.Body.Bytes(), &resp)
	assert.Equal(s.T(), "ok", resp["status"])
}

func TestIntegrationTestSuite(t *testing.T) {
	suite.Run(t, new(IntegrationTestSuite))
}

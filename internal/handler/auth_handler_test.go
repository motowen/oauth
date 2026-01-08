package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/internal/oauth/internal/mocks"
	"github.com/internal/oauth/internal/model"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func setupHandler() (*AuthHandler, *mocks.MockAuthService) {
	mockService := new(mocks.MockAuthService)
	handler := NewAuthHandler(mockService)
	return handler, mockService
}

func TestPostToken_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"client_id":"client-123","client_secret":"secret-123"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("GenerateToken", mock.Anything, mock.MatchedBy(func(r *model.TokenRequest) bool {
		return r.ClientID == "client-123" && r.ClientSecret == "secret-123"
	})).Return(&model.TokenResponse{
		AccessToken: "test-token",
		TokenType:   "Bearer",
		ExpiresIn:   3600,
	}, nil)

	err := h.PostToken(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp model.TokenResponse
	json.Unmarshal(rec.Body.Bytes(), &resp)
	assert.Equal(t, "test-token", resp.AccessToken)
	assert.Equal(t, "Bearer", resp.TokenType)
	mockService.AssertExpectations(t)
}

func TestPostToken_InvalidCredentials(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"client_id":"client-123","client_secret":"wrong-secret"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("GenerateToken", mock.Anything, mock.Anything).Return(nil, model.ErrInvalidCredentials)

	err := h.PostToken(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostToken_ClientInactive(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"client_id":"client-123","client_secret":"secret-123"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("GenerateToken", mock.Anything, mock.Anything).Return(nil, model.ErrClientInactive)

	err := h.PostToken(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostToken_InvalidRequest(t *testing.T) {
	h, _ := setupHandler()
	e := echo.New()

	body := `{"client_id":""}` // Missing client_secret
	req := httptest.NewRequest(http.MethodPost, "/auth/token", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	err := h.PostToken(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestPostTokenRevoke_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"token":"valid-token"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token/revoke", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("RevokeToken", mock.Anything, "valid-token").Return(nil)

	err := h.PostTokenRevoke(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostTokenRevoke_InvalidToken(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"token":"invalid-token"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token/revoke", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("RevokeToken", mock.Anything, "invalid-token").Return(model.ErrInvalidToken)

	err := h.PostTokenRevoke(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostTokenValidate_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"token":"valid-token"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/token/validate", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("ValidateToken", mock.Anything, "valid-token").Return(&model.ValidateTokenResponse{
		Valid:      true,
		ClientID:   "client-123",
		ClientName: "test-service",
		ExpiresAt:  time.Now().Add(1 * time.Hour).Unix(),
	}, nil)

	err := h.PostTokenValidate(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)

	var resp model.ValidateTokenResponse
	json.Unmarshal(rec.Body.Bytes(), &resp)
	assert.True(t, resp.Valid)
	assert.Equal(t, "client-123", resp.ClientID)
	mockService.AssertExpectations(t)
}

func TestPostClient_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"name":"new-service","description":"A new service"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/clients", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("RegisterClient", mock.Anything, mock.MatchedBy(func(r *model.CreateClientRequest) bool {
		return r.Name == "new-service"
	})).Return(&model.CreateClientResponse{
		ID:           "client-123",
		Name:         "new-service",
		Description:  "A new service",
		ClientSecret: "secret-123",
		IsActive:     true,
		CreatedAt:    time.Now(),
	}, nil)

	err := h.PostClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusCreated, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostClient_AlreadyExists(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"name":"existing-service","description":"Test"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/clients", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	mockService.On("RegisterClient", mock.Anything, mock.Anything).Return(nil, model.ErrClientAlreadyExists)

	err := h.PostClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusConflict, rec.Code)
	mockService.AssertExpectations(t)
}

func TestGetClients_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/admin/clients?offset=0&limit=10", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	clients := []*model.ClientResponse{
		{ID: "client-1", Name: "service-1"},
		{ID: "client-2", Name: "service-2"},
	}

	mockService.On("ListClients", mock.Anything, 0, 10).Return(clients, int64(2), nil)

	err := h.GetClients(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	mockService.AssertExpectations(t)
}

func TestGetClient_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/admin/clients/client-123", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("client-123")

	mockService.On("GetClient", mock.Anything, "client-123").Return(&model.ClientResponse{
		ID:   "client-123",
		Name: "test-service",
	}, nil)

	err := h.GetClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	mockService.AssertExpectations(t)
}

func TestGetClient_NotFound(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodGet, "/admin/clients/nonexistent", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("nonexistent")

	mockService.On("GetClient", mock.Anything, "nonexistent").Return(nil, model.ErrClientNotFound)

	err := h.GetClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPutClient_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	body := `{"name":"updated-name"}`
	req := httptest.NewRequest(http.MethodPut, "/admin/clients/client-123", strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("client-123")

	mockService.On("UpdateClient", mock.Anything, "client-123", mock.Anything).Return(&model.ClientResponse{
		ID:   "client-123",
		Name: "updated-name",
	}, nil)

	err := h.PutClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	mockService.AssertExpectations(t)
}

func TestDeleteClient_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodDelete, "/admin/clients/client-123", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("client-123")

	mockService.On("DeleteClient", mock.Anything, "client-123").Return(nil)

	err := h.DeleteClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	mockService.AssertExpectations(t)
}

func TestDeleteClient_NotFound(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodDelete, "/admin/clients/nonexistent", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("nonexistent")

	mockService.On("DeleteClient", mock.Anything, "nonexistent").Return(model.ErrClientNotFound)

	err := h.DeleteClient(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, rec.Code)
	mockService.AssertExpectations(t)
}

func TestPostClientSecret_Success(t *testing.T) {
	h, mockService := setupHandler()
	e := echo.New()

	req := httptest.NewRequest(http.MethodPost, "/admin/clients/client-123/secret", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)
	c.SetParamNames("id")
	c.SetParamValues("client-123")

	mockService.On("RefreshClientSecret", mock.Anything, "client-123").Return(&model.RefreshSecretResponse{
		ClientID:     "client-123",
		ClientSecret: "new-secret",
	}, nil)

	err := h.PostClientSecret(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusOK, rec.Code)
	mockService.AssertExpectations(t)
}

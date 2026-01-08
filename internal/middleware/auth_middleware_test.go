package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/internal/oauth/internal/mocks"
	"github.com/internal/oauth/internal/model"
	"github.com/labstack/echo/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestAuthMiddleware_Success(t *testing.T) {
	e := echo.New()
	mockService := new(mocks.MockAuthService)

	mockService.On("ValidateToken", mock.Anything, "valid-token").Return(&model.ValidateTokenResponse{
		Valid:      true,
		ClientID:   "client-123",
		ClientName: "test-service",
		ExpiresAt:  time.Now().Add(1 * time.Hour).Unix(),
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer valid-token")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	handlerCalled := false
	handler := func(c echo.Context) error {
		handlerCalled = true
		return c.String(http.StatusOK, "success")
	}

	middleware := AuthMiddleware(mockService)
	err := middleware(handler)(c)

	assert.NoError(t, err)
	assert.True(t, handlerCalled)
	assert.Equal(t, "client-123", GetClientID(c))
	assert.Equal(t, "test-service", GetClientName(c))
}

func TestAuthMiddleware_MissingHeader(t *testing.T) {
	e := echo.New()
	mockService := new(mocks.MockAuthService)

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	handler := func(c echo.Context) error {
		return c.String(http.StatusOK, "success")
	}

	middleware := AuthMiddleware(mockService)
	err := middleware(handler)(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestAuthMiddleware_InvalidFormat(t *testing.T) {
	e := echo.New()
	mockService := new(mocks.MockAuthService)

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "InvalidFormat token")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	handler := func(c echo.Context) error {
		return c.String(http.StatusOK, "success")
	}

	middleware := AuthMiddleware(mockService)
	err := middleware(handler)(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestAuthMiddleware_InvalidToken(t *testing.T) {
	e := echo.New()
	mockService := new(mocks.MockAuthService)

	mockService.On("ValidateToken", mock.Anything, "invalid-token").Return(&model.ValidateTokenResponse{
		Valid: false,
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer invalid-token")
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	handler := func(c echo.Context) error {
		return c.String(http.StatusOK, "success")
	}

	middleware := AuthMiddleware(mockService)
	err := middleware(handler)(c)

	assert.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestGetClientID_Empty(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	assert.Equal(t, "", GetClientID(c))
}

func TestGetClientName_Empty(t *testing.T) {
	e := echo.New()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	c := e.NewContext(req, rec)

	assert.Equal(t, "", GetClientName(c))
}

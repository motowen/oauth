package middleware

import (
	"net/http"
	"strings"

	"github.com/internal/oauth/internal/model"
	"github.com/internal/oauth/internal/service"
	"github.com/labstack/echo/v4"
)

const (
	// ClientIDKey is the context key for the authenticated client ID
	ClientIDKey = "client_id"
	// ClientNameKey is the context key for the authenticated client name
	ClientNameKey = "client_name"
)

// AuthMiddleware creates a middleware for token validation
func AuthMiddleware(authService service.AuthService) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			// Get Authorization header
			authHeader := c.Request().Header.Get("Authorization")
			if authHeader == "" {
				return c.JSON(http.StatusUnauthorized, model.ErrorResponse{
					Error:   "unauthorized",
					Message: "Authorization header is required",
				})
			}

			// Check Bearer prefix
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
				return c.JSON(http.StatusUnauthorized, model.ErrorResponse{
					Error:   "unauthorized",
					Message: "Invalid authorization header format",
				})
			}

			token := parts[1]

			// Validate token
			resp, err := authService.ValidateToken(c.Request().Context(), token)
			if err != nil {
				return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
					Error:   "server_error",
					Message: "Failed to validate token",
				})
			}

			if !resp.Valid {
				return c.JSON(http.StatusUnauthorized, model.ErrorResponse{
					Error:   "unauthorized",
					Message: "Invalid or expired token",
				})
			}

			// Set client info in context
			c.Set(ClientIDKey, resp.ClientID)
			c.Set(ClientNameKey, resp.ClientName)

			return next(c)
		}
	}
}

// GetClientID extracts the client ID from the context
func GetClientID(c echo.Context) string {
	if id, ok := c.Get(ClientIDKey).(string); ok {
		return id
	}
	return ""
}

// GetClientName extracts the client name from the context
func GetClientName(c echo.Context) string {
	if name, ok := c.Get(ClientNameKey).(string); ok {
		return name
	}
	return ""
}

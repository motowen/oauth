package handler

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/go-playground/validator/v10"
	"github.com/internal/oauth/internal/model"
	"github.com/internal/oauth/internal/service"
	"github.com/labstack/echo/v4"
)

// AuthHandler handles HTTP requests for authentication
type AuthHandler struct {
	authService service.AuthService
	validate    *validator.Validate
}

// NewAuthHandler creates a new AuthHandler
func NewAuthHandler(authService service.AuthService) *AuthHandler {
	return &AuthHandler{
		authService: authService,
		validate:    validator.New(),
	}
}

// PostToken handles POST /auth/token - Generate access token
func (h *AuthHandler) PostToken(c echo.Context) error {
	var req model.TokenRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request body",
		})
	}

	if err := h.validate.Struct(req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "client_id and client_secret are required",
		})
	}

	resp, err := h.authService.GenerateToken(c.Request().Context(), &req)
	if err != nil {
		if errors.Is(err, model.ErrInvalidCredentials) {
			return c.JSON(http.StatusUnauthorized, model.ErrorResponse{
				Error:   "invalid_client",
				Message: "Invalid client credentials",
			})
		}
		if errors.Is(err, model.ErrClientInactive) {
			return c.JSON(http.StatusForbidden, model.ErrorResponse{
				Error:   "client_inactive",
				Message: "Client is inactive",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to generate token",
		})
	}

	return c.JSON(http.StatusOK, resp)
}

// PostTokenRevoke handles POST /auth/token/revoke - Revoke a token
func (h *AuthHandler) PostTokenRevoke(c echo.Context) error {
	var req model.RevokeTokenRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request body",
		})
	}

	if err := h.validate.Struct(req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "token is required",
		})
	}

	if err := h.authService.RevokeToken(c.Request().Context(), req.Token); err != nil {
		if errors.Is(err, model.ErrInvalidToken) || errors.Is(err, model.ErrTokenExpired) {
			return c.JSON(http.StatusBadRequest, model.ErrorResponse{
				Error:   "invalid_token",
				Message: "Token is invalid or expired",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to revoke token",
		})
	}

	return c.NoContent(http.StatusNoContent)
}

// PostTokenValidate handles POST /auth/token/validate - Validate a token
func (h *AuthHandler) PostTokenValidate(c echo.Context) error {
	var req model.ValidateTokenRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request body",
		})
	}

	if err := h.validate.Struct(req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "token is required",
		})
	}

	resp, err := h.authService.ValidateToken(c.Request().Context(), req.Token)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to validate token",
		})
	}

	return c.JSON(http.StatusOK, resp)
}

// PostClient handles POST /admin/clients - Register a new client
func (h *AuthHandler) PostClient(c echo.Context) error {
	var req model.CreateClientRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request body",
		})
	}

	if err := h.validate.Struct(req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Validation failed: name is required (3-100 characters)",
		})
	}

	resp, err := h.authService.RegisterClient(c.Request().Context(), &req)
	if err != nil {
		if errors.Is(err, model.ErrClientAlreadyExists) {
			return c.JSON(http.StatusConflict, model.ErrorResponse{
				Error:   "client_exists",
				Message: "A client with this name already exists",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to create client",
		})
	}

	return c.JSON(http.StatusCreated, resp)
}

// GetClients handles GET /admin/clients - List all clients
func (h *AuthHandler) GetClients(c echo.Context) error {
	offset, _ := strconv.Atoi(c.QueryParam("offset"))
	limit, _ := strconv.Atoi(c.QueryParam("limit"))
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	clients, total, err := h.authService.ListClients(c.Request().Context(), offset, limit)
	if err != nil {
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to list clients",
		})
	}

	return c.JSON(http.StatusOK, map[string]interface{}{
		"data":   clients,
		"total":  total,
		"offset": offset,
		"limit":  limit,
	})
}

// GetClient handles GET /admin/clients/:id - Get a single client
func (h *AuthHandler) GetClient(c echo.Context) error {
	id := c.Param("id")

	client, err := h.authService.GetClient(c.Request().Context(), id)
	if err != nil {
		if errors.Is(err, model.ErrClientNotFound) {
			return c.JSON(http.StatusNotFound, model.ErrorResponse{
				Error:   "not_found",
				Message: "Client not found",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to get client",
		})
	}

	return c.JSON(http.StatusOK, client)
}

// PutClient handles PUT /admin/clients/:id - Update a client
func (h *AuthHandler) PutClient(c echo.Context) error {
	id := c.Param("id")

	var req model.UpdateClientRequest
	if err := c.Bind(&req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Invalid request body",
		})
	}

	if err := h.validate.Struct(req); err != nil {
		return c.JSON(http.StatusBadRequest, model.ErrorResponse{
			Error:   "invalid_request",
			Message: "Validation failed",
		})
	}

	client, err := h.authService.UpdateClient(c.Request().Context(), id, &req)
	if err != nil {
		if errors.Is(err, model.ErrClientNotFound) {
			return c.JSON(http.StatusNotFound, model.ErrorResponse{
				Error:   "not_found",
				Message: "Client not found",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to update client",
		})
	}

	return c.JSON(http.StatusOK, client)
}

// DeleteClient handles DELETE /admin/clients/:id - Delete a client
func (h *AuthHandler) DeleteClient(c echo.Context) error {
	id := c.Param("id")

	if err := h.authService.DeleteClient(c.Request().Context(), id); err != nil {
		if errors.Is(err, model.ErrClientNotFound) {
			return c.JSON(http.StatusNotFound, model.ErrorResponse{
				Error:   "not_found",
				Message: "Client not found",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to delete client",
		})
	}

	return c.NoContent(http.StatusNoContent)
}

// PostClientSecret handles POST /admin/clients/:id/secret - Refresh client secret
func (h *AuthHandler) PostClientSecret(c echo.Context) error {
	id := c.Param("id")

	resp, err := h.authService.RefreshClientSecret(c.Request().Context(), id)
	if err != nil {
		if errors.Is(err, model.ErrClientNotFound) {
			return c.JSON(http.StatusNotFound, model.ErrorResponse{
				Error:   "not_found",
				Message: "Client not found",
			})
		}
		return c.JSON(http.StatusInternalServerError, model.ErrorResponse{
			Error:   "server_error",
			Message: "Failed to refresh client secret",
		})
	}

	return c.JSON(http.StatusOK, resp)
}

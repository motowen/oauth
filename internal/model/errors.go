package model

import "errors"

// Domain errors
var (
	ErrClientNotFound      = errors.New("client not found")
	ErrClientInactive      = errors.New("client is inactive")
	ErrInvalidCredentials  = errors.New("invalid client credentials")
	ErrInvalidToken        = errors.New("invalid token")
	ErrTokenExpired        = errors.New("token has expired")
	ErrTokenRevoked        = errors.New("token has been revoked")
	ErrClientAlreadyExists = errors.New("client with this name already exists")
)

// ErrorResponse is the standard error response format
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
}

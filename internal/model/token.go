package model

import (
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TokenRequest is the request body for obtaining an access token
type TokenRequest struct {
	ClientID     string `json:"client_id" validate:"required"`
	ClientSecret string `json:"client_secret" validate:"required"`
}

// TokenResponse is the response body containing the access token
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"` // Token lifetime in seconds
}

// TokenClaims represents the JWT claims
type TokenClaims struct {
	ClientID   string `json:"client_id"`
	ClientName string `json:"client_name"`
	jwt.RegisteredClaims
}

// RevokedToken represents a revoked token stored in the database
type RevokedToken struct {
	ID        string    `bson:"_id"`
	TokenHash string    `bson:"token_hash"` // Hash of the token for lookup
	ClientID  string    `bson:"client_id"`
	ExpiresAt time.Time `bson:"expires_at"` // Original expiry time, used for cleanup
	RevokedAt time.Time `bson:"revoked_at"`
}

// RevokeTokenRequest is the request body for revoking a token
type RevokeTokenRequest struct {
	Token string `json:"token" validate:"required"`
}

// ValidateTokenRequest is the request body for validating a token
type ValidateTokenRequest struct {
	Token string `json:"token" validate:"required"`
}

// ValidateTokenResponse is the response body for token validation
type ValidateTokenResponse struct {
	Valid      bool   `json:"valid"`
	ClientID   string `json:"client_id,omitempty"`
	ClientName string `json:"client_name,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
}

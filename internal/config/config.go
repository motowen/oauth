package config

import (
	"os"
	"strconv"
	"time"
)

// Config holds all configuration for the application
type Config struct {
	// Server settings
	ServerPort string

	// MongoDB settings
	MongoURI      string
	MongoDatabase string

	// JWT settings
	JWTSecret       string
	TokenExpiration time.Duration
}

// Load loads configuration from environment variables with defaults
func Load() *Config {
	return &Config{
		ServerPort:      getEnv("SERVER_PORT", "8080"),
		MongoURI:        getEnv("MONGO_URI", "mongodb://localhost:27017"),
		MongoDatabase:   getEnv("MONGO_DATABASE", "oauth"),
		JWTSecret:       getEnv("JWT_SECRET", "your-256-bit-secret-change-in-production"),
		TokenExpiration: getDurationEnv("TOKEN_EXPIRATION_HOURS", 24) * time.Hour,
	}
}

func getEnv(key, defaultValue string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return defaultValue
}

func getDurationEnv(key string, defaultValue int) time.Duration {
	if value, exists := os.LookupEnv(key); exists {
		if intValue, err := strconv.Atoi(value); err == nil {
			return time.Duration(intValue)
		}
	}
	return time.Duration(defaultValue)
}

package main

import (
	"context"
	"log"
	"time"

	"github.com/internal/oauth/internal/config"
	"github.com/internal/oauth/internal/handler"
	"github.com/internal/oauth/internal/repository"
	"github.com/internal/oauth/internal/router"
	"github.com/internal/oauth/internal/service"
	"github.com/internal/oauth/pkg/jwt"
	"github.com/labstack/echo/v4"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

func main() {
	// Load configuration
	cfg := config.Load()

	// Connect to MongoDB
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := mongo.Connect(ctx, options.Client().ApplyURI(cfg.MongoURI))
	if err != nil {
		log.Fatalf("Failed to connect to MongoDB: %v", err)
	}
	defer func() {
		if err := client.Disconnect(context.Background()); err != nil {
			log.Printf("Failed to disconnect MongoDB: %v", err)
		}
	}()

	// Ping MongoDB
	if err := client.Ping(ctx, nil); err != nil {
		log.Fatalf("Failed to ping MongoDB: %v", err)
	}
	log.Println("Connected to MongoDB")

	db := client.Database(cfg.MongoDatabase)

	// Initialize repositories
	clientRepo := repository.NewMongoClientRepository(db)
	tokenRepo := repository.NewMongoTokenRepository(db)

	// Ensure indexes
	if err := clientRepo.EnsureIndexes(ctx); err != nil {
		log.Printf("Warning: Failed to create client indexes: %v", err)
	}
	if err := tokenRepo.EnsureIndexes(ctx); err != nil {
		log.Printf("Warning: Failed to create token indexes: %v", err)
	}

	// Initialize JWT manager
	jwtManager := jwt.NewJWTManager(cfg.JWTSecret, cfg.TokenExpiration)

	// Initialize service
	authService := service.NewAuthService(clientRepo, tokenRepo, jwtManager)

	// Initialize handler
	authHandler := handler.NewAuthHandler(authService)

	// Setup Echo
	e := echo.New()
	router.Setup(e, authHandler, authService)

	// Start server
	log.Printf("Starting server on port %s", cfg.ServerPort)
	if err := e.Start(":" + cfg.ServerPort); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}

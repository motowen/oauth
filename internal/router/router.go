package router

import (
	"net/http"

	"github.com/internal/oauth/internal/handler"
	"github.com/internal/oauth/internal/middleware"
	"github.com/internal/oauth/internal/service"
	"github.com/labstack/echo/v4"
	echoMiddleware "github.com/labstack/echo/v4/middleware"
)

// Setup configures all routes for the application
func Setup(e *echo.Echo, authHandler *handler.AuthHandler, authService service.AuthService) {
	// Global middleware
	e.Use(echoMiddleware.Logger())
	e.Use(echoMiddleware.Recover())
	e.Use(echoMiddleware.CORS())

	// Health check
	e.GET("/health", func(c echo.Context) error {
		return c.JSON(http.StatusOK, map[string]string{"status": "ok"})
	})

	// Auth routes (public)
	auth := e.Group("/auth")
	{
		auth.POST("/token", authHandler.PostToken)
		auth.POST("/token/revoke", authHandler.PostTokenRevoke)
		auth.POST("/token/validate", authHandler.PostTokenValidate)
	}

	// Admin routes (for managing clients)
	admin := e.Group("/admin")
	{
		clients := admin.Group("/clients")
		{
			clients.POST("", authHandler.PostClient)
			clients.GET("", authHandler.GetClients)
			clients.GET("/:id", authHandler.GetClient)
			clients.PUT("/:id", authHandler.PutClient)
			clients.DELETE("/:id", authHandler.DeleteClient)
			clients.POST("/:id/secret", authHandler.PostClientSecret)
		}
	}

	// Protected API routes (example)
	api := e.Group("/api")
	api.Use(middleware.AuthMiddleware(authService))
	{
		api.GET("/protected", func(c echo.Context) error {
			clientID := middleware.GetClientID(c)
			clientName := middleware.GetClientName(c)
			return c.JSON(http.StatusOK, map[string]string{
				"message":     "You have access to this protected resource",
				"client_id":   clientID,
				"client_name": clientName,
			})
		})
	}
}

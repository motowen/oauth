package repository

import (
	"context"
	"time"

	"github.com/internal/oauth/internal/model"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const revokedTokenCollection = "revoked_tokens"

// MongoTokenRepository implements TokenRepository using MongoDB
type MongoTokenRepository struct {
	db *mongo.Database
}

// NewMongoTokenRepository creates a new MongoTokenRepository
func NewMongoTokenRepository(db *mongo.Database) *MongoTokenRepository {
	return &MongoTokenRepository{db: db}
}

// Collection returns the revoked_tokens collection
func (r *MongoTokenRepository) Collection() *mongo.Collection {
	return r.db.Collection(revokedTokenCollection)
}

// Revoke stores a revoked token
func (r *MongoTokenRepository) Revoke(ctx context.Context, token *model.RevokedToken) error {
	_, err := r.Collection().InsertOne(ctx, token)
	return err
}

// IsRevoked checks if a token has been revoked
func (r *MongoTokenRepository) IsRevoked(ctx context.Context, tokenHash string) (bool, error) {
	count, err := r.Collection().CountDocuments(ctx, bson.M{"token_hash": tokenHash})
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

// CleanupExpired removes expired revoked tokens (tokens that would have expired anyway)
func (r *MongoTokenRepository) CleanupExpired(ctx context.Context) (int64, error) {
	result, err := r.Collection().DeleteMany(ctx, bson.M{
		"expires_at": bson.M{"$lt": time.Now()},
	})
	if err != nil {
		return 0, err
	}
	return result.DeletedCount, nil
}

// EnsureIndexes creates necessary indexes for the revoked_tokens collection
func (r *MongoTokenRepository) EnsureIndexes(ctx context.Context) error {
	indexes := []mongo.IndexModel{
		{
			Keys: bson.D{{Key: "token_hash", Value: 1}},
		},
		{
			Keys:    bson.D{{Key: "expires_at", Value: 1}},
			Options: options.Index().SetExpireAfterSeconds(0), // TTL index for automatic cleanup
		},
	}
	_, err := r.Collection().Indexes().CreateMany(ctx, indexes)
	return err
}

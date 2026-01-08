package repository

import (
	"context"
	"errors"

	"github.com/internal/oauth/internal/model"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

const clientCollection = "clients"

// MongoClientRepository implements ClientRepository using MongoDB
type MongoClientRepository struct {
	db *mongo.Database
}

// NewMongoClientRepository creates a new MongoClientRepository
func NewMongoClientRepository(db *mongo.Database) *MongoClientRepository {
	return &MongoClientRepository{db: db}
}

// Collection returns the clients collection
func (r *MongoClientRepository) Collection() *mongo.Collection {
	return r.db.Collection(clientCollection)
}

// Create creates a new client
func (r *MongoClientRepository) Create(ctx context.Context, client *model.Client) error {
	_, err := r.Collection().InsertOne(ctx, client)
	if mongo.IsDuplicateKeyError(err) {
		return model.ErrClientAlreadyExists
	}
	return err
}

// GetByID retrieves a client by ID
func (r *MongoClientRepository) GetByID(ctx context.Context, id string) (*model.Client, error) {
	var client model.Client
	err := r.Collection().FindOne(ctx, bson.M{"_id": id}).Decode(&client)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, model.ErrClientNotFound
	}
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// GetByName retrieves a client by name
func (r *MongoClientRepository) GetByName(ctx context.Context, name string) (*model.Client, error) {
	var client model.Client
	err := r.Collection().FindOne(ctx, bson.M{"name": name}).Decode(&client)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, model.ErrClientNotFound
	}
	if err != nil {
		return nil, err
	}
	return &client, nil
}

// Update updates an existing client
func (r *MongoClientRepository) Update(ctx context.Context, client *model.Client) error {
	result, err := r.Collection().ReplaceOne(ctx, bson.M{"_id": client.ID}, client)
	if err != nil {
		return err
	}
	if result.MatchedCount == 0 {
		return model.ErrClientNotFound
	}
	return nil
}

// Delete deletes a client by ID
func (r *MongoClientRepository) Delete(ctx context.Context, id string) error {
	result, err := r.Collection().DeleteOne(ctx, bson.M{"_id": id})
	if err != nil {
		return err
	}
	if result.DeletedCount == 0 {
		return model.ErrClientNotFound
	}
	return nil
}

// List retrieves all clients with pagination
func (r *MongoClientRepository) List(ctx context.Context, offset, limit int) ([]*model.Client, int64, error) {
	// Get total count
	total, err := r.Collection().CountDocuments(ctx, bson.M{})
	if err != nil {
		return nil, 0, err
	}

	// Get paginated results
	opts := options.Find().
		SetSkip(int64(offset)).
		SetLimit(int64(limit)).
		SetSort(bson.D{{Key: "created_at", Value: -1}})

	cursor, err := r.Collection().Find(ctx, bson.M{}, opts)
	if err != nil {
		return nil, 0, err
	}
	defer cursor.Close(ctx)

	var clients []*model.Client
	if err := cursor.All(ctx, &clients); err != nil {
		return nil, 0, err
	}

	return clients, total, nil
}

// EnsureIndexes creates necessary indexes for the clients collection
func (r *MongoClientRepository) EnsureIndexes(ctx context.Context) error {
	indexes := []mongo.IndexModel{
		{
			Keys:    bson.D{{Key: "name", Value: 1}},
			Options: options.Index().SetUnique(true),
		},
	}
	_, err := r.Collection().Indexes().CreateMany(ctx, indexes)
	return err
}

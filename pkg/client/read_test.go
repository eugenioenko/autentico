package client

import (
	"testing"

	"github.com/eugenioenko/autentico/pkg/api"
	"github.com/eugenioenko/autentico/pkg/db"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	"github.com/stretchr/testify/assert"
)

func TestClientByClientID(t *testing.T) {
	_, err := db.InitTestDB()
	if err != nil {
		t.Fatalf("Failed to initialize test database: %v", err)
	}
	defer db.CloseDB()

	// Create a client first
	request := ClientCreateRequest{
		ClientName:   "Test App",
		RedirectURIs: []string{"http://localhost:3000/callback"},
	}

	created, err := CreateClient(request)
	assert.NoError(t, err)

	// Retrieve the client
	client, err := ClientByClientID(created.ClientID)
	assert.NoError(t, err)
	assert.Equal(t, created.ClientID, client.ClientID)
	assert.Equal(t, "Test App", client.ClientName)
	assert.True(t, client.IsActive)
}

func TestClientByClientIDNotFound(t *testing.T) {
	_, err := db.InitTestDB()
	if err != nil {
		t.Fatalf("Failed to initialize test database: %v", err)
	}
	defer db.CloseDB()

	_, err = ClientByClientID("nonexistent-client")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestListClients(t *testing.T) {
	_, err := db.InitTestDB()
	if err != nil {
		t.Fatalf("Failed to initialize test database: %v", err)
	}
	defer db.CloseDB()

	// Create some clients
	_, err = CreateClient(ClientCreateRequest{
		ClientName:   "App 1",
		RedirectURIs: []string{"http://localhost:3001/callback"},
	})
	assert.NoError(t, err)

	_, err = CreateClient(ClientCreateRequest{
		ClientName:   "App 2",
		RedirectURIs: []string{"http://localhost:3002/callback"},
	})
	assert.NoError(t, err)

	// List clients
	clients, _, err := ListClientsWithParams(api.ListParams{Limit: 100})
	assert.NoError(t, err)
	assert.Len(t, clients, 2)
}

func TestClientByID(t *testing.T) {
	testutils.WithTestDB(t)

	// Create a client first
	request := ClientCreateRequest{
		ClientName:   "Test App",
		RedirectURIs: []string{"http://localhost:3000/callback"},
	}

	created, err := CreateClient(request)
	assert.NoError(t, err)

	// Get the client by client_id to get the internal ID
	clientByClientID, err := ClientByClientID(created.ClientID)
	assert.NoError(t, err)

	// Retrieve by internal ID
	client, err := ClientByID(clientByClientID.ID)
	assert.NoError(t, err)
	assert.Equal(t, created.ClientID, client.ClientID)
	assert.Equal(t, "Test App", client.ClientName)
}

func TestClientByID_NotFound(t *testing.T) {
	testutils.WithTestDB(t)

	_, err := ClientByID("nonexistent-id")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestClientByClientID_ExcludesInactive(t *testing.T) {
	testutils.WithTestDB(t)

	created, err := CreateClient(ClientCreateRequest{
		ClientName:   "Deactivated App",
		RedirectURIs: []string{"http://localhost:3000/callback"},
	})
	assert.NoError(t, err)

	err = UpdateClient(created.ClientID, ClientUpdateRequest{IsActive: boolPtr(false)})
	assert.NoError(t, err)

	_, err = ClientByClientID(created.ClientID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestClientByID_ExcludesInactive(t *testing.T) {
	testutils.WithTestDB(t)

	created, err := CreateClient(ClientCreateRequest{
		ClientName:   "Deactivated App",
		RedirectURIs: []string{"http://localhost:3000/callback"},
	})
	assert.NoError(t, err)

	c, err := ClientByClientIDIncludingDisabled(created.ClientID)
	assert.NoError(t, err)

	err = UpdateClient(created.ClientID, ClientUpdateRequest{IsActive: boolPtr(false)})
	assert.NoError(t, err)

	_, err = ClientByID(c.ID)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestListClients_ExcludesInactive(t *testing.T) {
	testutils.WithTestDB(t)

	// Create two clients
	created1, err := CreateClient(ClientCreateRequest{
		ClientName:   "Active App",
		RedirectURIs: []string{"http://localhost:3001/callback"},
	})
	assert.NoError(t, err)

	created2, err := CreateClient(ClientCreateRequest{
		ClientName:   "Inactive App",
		RedirectURIs: []string{"http://localhost:3002/callback"},
	})
	assert.NoError(t, err)

	// Deactivate the second client
	err = UpdateClient(created2.ClientID, ClientUpdateRequest{IsActive: boolPtr(false)})
	assert.NoError(t, err)

	// List all clients returns both
	all, total, err := ListClientsWithParams(api.ListParams{Limit: 100})
	assert.NoError(t, err)
	assert.Len(t, all, 2)
	assert.Equal(t, 2, total)

	// Filter by is_active=1 returns only the active one
	active, activeTotal, err := ListClientsWithParams(api.ListParams{
		Limit:   100,
		Filters: map[string]string{"is_active": "1"},
	})
	assert.NoError(t, err)
	assert.Len(t, active, 1)
	assert.Equal(t, 1, activeTotal)
	assert.Equal(t, created1.ClientID, active[0].ClientID)
}

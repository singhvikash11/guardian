package ranger_test

import (
	"context"
	"errors"
	"testing"

	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/mocks"
	"github.com/goto/guardian/plugins/providers/ranger"
	rangermocks "github.com/goto/guardian/plugins/providers/ranger/mocks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestGetType(t *testing.T) {
	crypto := new(mocks.Crypto)
	p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
	assert.Equal(t, domain.ProviderTypeRanger, p.GetType())
}

func TestGetAccountTypes(t *testing.T) {
	crypto := new(mocks.Crypto)
	p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
	assert.Equal(t, []string{ranger.AccountTypeUser}, p.GetAccountTypes())
}

func TestCreateConfig(t *testing.T) {
	t.Run("should return error for invalid credentials", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		p := ranger.NewProvider("", crypto)

		err := p.CreateConfig(&domain.ProviderConfig{
			Credentials: ranger.Credentials{Host: "", Username: "", Password: ""},
		})
		assert.Error(t, err)
	})

	t.Run("should return error for invalid resource type", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		p := ranger.NewProvider("", crypto)

		err := p.CreateConfig(&domain.ProviderConfig{
			Credentials: ranger.Credentials{
				Host:     "http://localhost:6080",
				Username: "admin",
				Password: "admin",
			},
			Resources: []*domain.ResourceConfig{{Type: "invalid"}},
		})
		assert.Error(t, err)
	})

	t.Run("should encrypt password and succeed for valid config", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		crypto.On("Encrypt", "admin-pass").Return("encrypted", nil).Once()
		p := ranger.NewProvider("", crypto)

		pc := &domain.ProviderConfig{
			Credentials: ranger.Credentials{
				Host:     "http://localhost:6080",
				Username: "admin",
				Password: "admin-pass",
			},
			Resources: []*domain.ResourceConfig{
				{
					Type: ranger.ResourceTypeRole,
					Roles: []*domain.Role{
						{ID: "member", Name: "Member", Permissions: []interface{}{ranger.RoleMember}},
						{ID: "admin", Name: "Admin", Permissions: []interface{}{ranger.RoleAdmin}},
					},
				},
			},
		}

		err := p.CreateConfig(pc)
		assert.NoError(t, err)
		crypto.AssertExpectations(t)
	})
}

func TestGetResources(t *testing.T) {
	t.Run("should map ranger roles to domain resources", func(t *testing.T) {
		providerURN := "test-urn"
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		client.On("ListRoles", mock.Anything).Return([]*ranger.Role{
			{ID: 1, Name: "role-a", Description: "desc"},
		}, nil).Once()

		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := &domain.ProviderConfig{
			Type:        domain.ProviderTypeRanger,
			URN:         providerURN,
			Credentials: map[string]interface{}{"host": "http://localhost:6080", "username": "u", "password": "p"},
			Resources:   []*domain.ResourceConfig{{Type: ranger.ResourceTypeRole}},
		}

		resources, err := p.GetResources(context.Background(), pc)
		assert.NoError(t, err)
		assert.Len(t, resources, 1)
		assert.Equal(t, ranger.ResourceTypeRole, resources[0].Type)
		assert.Equal(t, "1", resources[0].URN)
		assert.Equal(t, "role-a", resources[0].Name)
		client.AssertExpectations(t)
	})
}

func TestGrantAccess(t *testing.T) {
	providerURN := "test-urn"
	baseResource := &domain.Resource{
		Type:         ranger.ResourceTypeRole,
		URN:          "5",
		Name:         "role-a",
		ProviderType: domain.ProviderTypeRanger,
		ProviderURN:  providerURN,
	}

	newProviderConfig := func() *domain.ProviderConfig {
		return &domain.ProviderConfig{
			Type:        domain.ProviderTypeRanger,
			URN:         providerURN,
			Credentials: map[string]interface{}{"host": "http://localhost:6080", "username": "u", "password": "p"},
		}
	}

	t.Run("should grant member access with isAdmin=false", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		client.On("GrantRoleAccess", mock.Anything, mock.AnythingOfType("*ranger.Role"), "user1", false).Return(nil).Once()

		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := newProviderConfig()
		grant := domain.Grant{AccountID: "user1", AccountType: ranger.AccountTypeUser, Permissions: []string{ranger.RoleMember}, Resource: baseResource}

		err := p.GrantAccess(context.Background(), pc, grant)
		assert.NoError(t, err)
		client.AssertExpectations(t)
	})

	t.Run("should grant admin access with isAdmin=true", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		client.On("GrantRoleAccess", mock.Anything, mock.AnythingOfType("*ranger.Role"), "user1", true).Return(nil).Once()

		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := newProviderConfig()
		grant := domain.Grant{AccountID: "user1", Permissions: []string{ranger.RoleAdmin}, Resource: baseResource}

		err := p.GrantAccess(context.Background(), pc, grant)
		assert.NoError(t, err)
		client.AssertExpectations(t)
	})

	t.Run("should return error for invalid resource type", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := newProviderConfig()
		grant := domain.Grant{AccountID: "user1", Permissions: []string{ranger.RoleMember}, Resource: &domain.Resource{Type: "invalid"}}

		err := p.GrantAccess(context.Background(), pc, grant)
		assert.ErrorIs(t, err, ranger.ErrInvalidResourceType)
	})
}

func TestRevokeAccess(t *testing.T) {
	providerURN := "test-urn"

	t.Run("should revoke access", func(t *testing.T) {
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		client.On("RevokeRoleAccess", mock.Anything, mock.AnythingOfType("*ranger.Role"), "user1").Return(nil).Once()

		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := &domain.ProviderConfig{
			Type:        domain.ProviderTypeRanger,
			URN:         providerURN,
			Credentials: map[string]interface{}{"host": "http://localhost:6080", "username": "u", "password": "p"},
		}
		grant := domain.Grant{
			AccountID:   "user1",
			Permissions: []string{ranger.RoleMember},
			Resource: &domain.Resource{
				Type: ranger.ResourceTypeRole, URN: "5", Name: "role-a",
				ProviderType: domain.ProviderTypeRanger, ProviderURN: providerURN,
			},
		}

		err := p.RevokeAccess(context.Background(), pc, grant)
		assert.NoError(t, err)
		client.AssertExpectations(t)
	})

	t.Run("should propagate client error", func(t *testing.T) {
		providerURN := "test-urn"
		crypto := new(mocks.Crypto)
		client := new(rangermocks.RangerClient)
		client.On("RevokeRoleAccess", mock.Anything, mock.AnythingOfType("*ranger.Role"), "user1").Return(errors.New("boom")).Once()

		p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)
		p.Clients = map[string]ranger.RangerClient{providerURN: client}

		pc := &domain.ProviderConfig{
			Type:        domain.ProviderTypeRanger,
			URN:         providerURN,
			Credentials: map[string]interface{}{"host": "http://localhost:6080", "username": "u", "password": "p"},
		}
		grant := domain.Grant{
			AccountID:   "user1",
			Permissions: []string{ranger.RoleMember},
			Resource:    &domain.Resource{Type: ranger.ResourceTypeRole, URN: "5", ProviderType: domain.ProviderTypeRanger, ProviderURN: providerURN},
		}

		err := p.RevokeAccess(context.Background(), pc, grant)
		assert.Error(t, err)
	})
}

func TestGetRoles(t *testing.T) {
	crypto := new(mocks.Crypto)
	p := ranger.NewProvider(domain.ProviderTypeRanger, crypto)

	pc := &domain.ProviderConfig{
		Resources: []*domain.ResourceConfig{
			{Type: ranger.ResourceTypeRole, Roles: []*domain.Role{{ID: "member", Name: "Member"}}},
		},
	}

	roles, err := p.GetRoles(pc, ranger.ResourceTypeRole)
	assert.NoError(t, err)
	assert.Len(t, roles, 1)
	assert.Equal(t, "member", roles[0].ID)
}

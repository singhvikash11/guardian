package ranger

import (
	"context"
	"fmt"

	pv "github.com/goto/guardian/core/provider"
	"github.com/goto/guardian/domain"
	"github.com/goto/guardian/utils"
	"github.com/mitchellh/mapstructure"
)

type provider struct {
	pv.UnimplementedClient
	pv.PermissionManager

	typeName string
	Clients  map[string]RangerClient
	crypto   domain.Crypto
}

func NewProvider(typeName string, crypto domain.Crypto) *provider {
	return &provider{
		typeName: typeName,
		Clients:  map[string]RangerClient{},
		crypto:   crypto,
	}
}

func (p *provider) GetType() string {
	return p.typeName
}

func (p *provider) CreateConfig(pc *domain.ProviderConfig) error {
	c := NewConfig(pc, p.crypto)

	if err := c.ParseAndValidate(); err != nil {
		return err
	}

	return c.EncryptCredentials()
}

func (p *provider) GetResources(ctx context.Context, pc *domain.ProviderConfig) ([]*domain.Resource, error) {
	var creds Credentials
	if err := mapstructure.Decode(pc.Credentials, &creds); err != nil {
		return nil, err
	}

	client, err := p.getClient(pc.URN, creds)
	if err != nil {
		return nil, err
	}

	roles, err := client.ListRoles(ctx)
	if err != nil {
		return nil, err
	}

	resources := []*domain.Resource{}
	for _, r := range roles {
		res := r.ToDomain()
		res.ProviderType = pc.Type
		res.ProviderURN = pc.URN
		res.GlobalURN = utils.GetGlobalURN("ranger", pc.URN, ResourceTypeRole, res.URN)
		resources = append(resources, res)
	}

	return resources, nil
}

func (p *provider) GrantAccess(ctx context.Context, pc *domain.ProviderConfig, a domain.Grant) error {
	var creds Credentials
	if err := mapstructure.Decode(pc.Credentials, &creds); err != nil {
		return err
	}

	client, err := p.getClient(pc.URN, creds)
	if err != nil {
		return err
	}

	if a.Resource.Type != ResourceTypeRole {
		return ErrInvalidResourceType
	}

	role := new(Role)
	if err := role.FromDomain(a.Resource); err != nil {
		return err
	}

	for _, permission := range getPermissions(a) {
		isAdmin := string(permission) == RoleAdmin
		if err := client.GrantRoleAccess(ctx, role, a.AccountID, isAdmin); err != nil {
			return err
		}
	}

	return nil
}

func (p *provider) RevokeAccess(ctx context.Context, pc *domain.ProviderConfig, a domain.Grant) error {
	var creds Credentials
	if err := mapstructure.Decode(pc.Credentials, &creds); err != nil {
		return err
	}

	client, err := p.getClient(pc.URN, creds)
	if err != nil {
		return err
	}

	if a.Resource.Type != ResourceTypeRole {
		return ErrInvalidResourceType
	}

	role := new(Role)
	if err := role.FromDomain(a.Resource); err != nil {
		return err
	}

	if err := client.RevokeRoleAccess(ctx, role, a.AccountID); err != nil {
		return err
	}

	return nil
}

func (p *provider) GetRoles(pc *domain.ProviderConfig, resourceType string) ([]*domain.Role, error) {
	return pv.GetRoles(pc, resourceType)
}

func (p *provider) GetAccountTypes() []string {
	return []string{AccountTypeUser}
}

func (p *provider) getClient(providerURN string, credentials Credentials) (RangerClient, error) {
	if p.Clients[providerURN] != nil {
		return p.Clients[providerURN], nil
	}

	if err := credentials.Decrypt(p.crypto); err != nil {
		return nil, fmt.Errorf("decrypting credentials: %w", err)
	}

	client, err := NewClient(&ClientConfig{
		Host:     credentials.Host,
		Username: credentials.Username,
		Password: credentials.Password,
	})
	if err != nil {
		return nil, err
	}

	p.Clients[providerURN] = client
	return client, nil
}

func getPermissions(a domain.Grant) []Permission {
	var permissions []Permission
	for _, p := range a.Permissions {
		permissions = append(permissions, Permission(p))
	}
	return permissions
}

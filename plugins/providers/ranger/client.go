package ranger

import (
	"bytes"
	"context"
	b64 "encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/goto/guardian/pkg/opentelemetry/otelhttpclient"
)

//go:generate mockery --name=RangerClient --exported --with-expecter
type RangerClient interface {
	ListRoles(ctx context.Context) ([]*Role, error)
	GrantRoleAccess(ctx context.Context, role *Role, user string, isAdmin bool) error
	RevokeRoleAccess(ctx context.Context, role *Role, user string) error
}

type ClientConfig struct {
	Host       string `validate:"required,url" mapstructure:"host"`
	Username   string `validate:"required" mapstructure:"username"`
	Password   string `validate:"required" mapstructure:"password"`
	HTTPClient HTTPClient
}

// roleList mirrors Ranger's RangerRoleList response payload.
type roleList struct {
	Roles []*Role `json:"roles"`
}

// vxUser is a subset of Ranger's VXUser payload.
type vxUser struct {
	Name         string `json:"name"`
	EmailAddress string `json:"emailAddress"`
}

// vxUserList mirrors Ranger's VXUserList response payload.
type vxUserList struct {
	VXUsers []vxUser `json:"vXUsers"`
}

// rangerRole is the full RangerRole object represented as a generic map so that
// all fields are preserved across a read-modify-write update (we only touch the
// "users" list). Role membership is changed via the standard role CRUD update
// (PUT /service/roles/roles/{id}); the by-id addUsersAndGroups sub-resource is
// not served consistently across Ranger builds.
type rangerRole = map[string]interface{}
type client struct {
	baseURL *url.URL

	username string
	password string

	httpClient HTTPClient
}

func NewClient(config *ClientConfig) (*client, error) {
	if err := validator.New().Struct(config); err != nil {
		return nil, err
	}

	httpClient := config.HTTPClient
	if httpClient == nil {
		httpClient = otelhttpclient.New("RangerHttpClient", nil)
	}

	baseURL, err := url.Parse(config.Host)
	if err != nil {
		return nil, err
	}

	return &client{
		baseURL:    baseURL,
		username:   config.Username,
		password:   config.Password,
		httpClient: httpClient,
	}, nil
}

func (c *client) ListRoles(ctx context.Context) ([]*Role, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "/service/roles/roles", nil)
	if err != nil {
		return nil, err
	}

	var result roleList
	res, body, err := c.do(req, &result)
	if err != nil {
		return nil, err
	}
	if !isSuccess(res.StatusCode) {
		return nil, fmt.Errorf("failed to list roles: unexpected status %d: %s", res.StatusCode, string(body))
	}

	return result.Roles, nil
}

// resolveUserByEmail looks up a Ranger user by their email address and returns
// the canonical Ranger user name to use for role membership. Ranger keys role
// membership by user name (which on this deployment equals the email), and does
// not auto-create users on role assignment — so resolving up-front lets us both
// honor email-based identity and return a clear error for unknown users.
// Returns ErrUserNotFound (wrapped) when no matching user exists.
func (c *client) resolveUserByEmail(ctx context.Context, email string) (string, error) {
	path := fmt.Sprintf("/service/xusers/users?emailAddress=%s", url.QueryEscape(email))
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return "", err
	}

	var list vxUserList
	res, body, err := c.do(req, &list)
	if err != nil {
		return "", err
	}
	if !isSuccess(res.StatusCode) {
		return "", fmt.Errorf("looking up ranger user by email %q: unexpected status %d: %s", email, res.StatusCode, string(body))
	}

	for _, u := range list.VXUsers {
		if strings.EqualFold(u.EmailAddress, email) && u.Name != "" {
			return u.Name, nil
		}
	}
	return "", fmt.Errorf("%w: no ranger user with email %q (user must be synced via usersync before role assignment)", ErrUserNotFound, email)
}

// getRole fetches the full RangerRole object so it can be modified and written
// back without dropping any fields.
func (c *client) getRole(ctx context.Context, id int64) (rangerRole, error) {
	path := fmt.Sprintf("/service/roles/roles/%d", id)
	req, err := c.newRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}

	var role rangerRole
	res, body, err := c.do(req, &role)
	if err != nil {
		return nil, err
	}
	if !isSuccess(res.StatusCode) {
		return nil, fmt.Errorf("fetching role %d: unexpected status %d: %s", id, res.StatusCode, string(body))
	}
	return role, nil
}

// updateRole writes the full RangerRole object back via the role CRUD endpoint.
func (c *client) updateRole(ctx context.Context, id int64, role rangerRole) error {
	path := fmt.Sprintf("/service/roles/roles/%d", id)
	req, err := c.newRequest(ctx, http.MethodPut, path, role)
	if err != nil {
		return err
	}

	res, body, err := c.do(req, nil)
	if err != nil {
		return err
	}
	if !isSuccess(res.StatusCode) {
		return fmt.Errorf("updating role %d: unexpected status %d: %s", id, res.StatusCode, string(body))
	}
	return nil
}

// roleUsers returns the role's users list as a slice, or an empty slice.
func roleUsers(role rangerRole) []interface{} {
	if u, ok := role["users"].([]interface{}); ok {
		return u
	}
	return []interface{}{}
}

func (c *client) GrantRoleAccess(ctx context.Context, role *Role, user string, isAdmin bool) error {
	userName, err := c.resolveUserByEmail(ctx, user)
	if err != nil {
		return err
	}

	current, err := c.getRole(ctx, role.ID)
	if err != nil {
		return err
	}

	users := roleUsers(current)
	found := false
	for _, u := range users {
		m, ok := u.(map[string]interface{})
		if !ok {
			continue
		}
		if name, _ := m["name"].(string); strings.EqualFold(name, userName) {
			m["isAdmin"] = isAdmin // idempotent; also promotes/demotes admin flag
			found = true
			break
		}
	}
	if !found {
		users = append(users, map[string]interface{}{"name": userName, "isAdmin": isAdmin})
	}
	current["users"] = users

	if err := c.updateRole(ctx, role.ID, current); err != nil {
		return fmt.Errorf("failed to grant role %q to user %q: %w", role.Name, user, err)
	}
	return nil
}

func (c *client) RevokeRoleAccess(ctx context.Context, role *Role, user string) error {
	userName, err := c.resolveUserByEmail(ctx, user)
	if err != nil {
		// If the user no longer exists in Ranger there is nothing to revoke.
		if errors.Is(err, ErrUserNotFound) {
			return nil
		}
		return err
	}

	current, err := c.getRole(ctx, role.ID)
	if err != nil {
		return err
	}

	users := roleUsers(current)
	remaining := make([]interface{}, 0, len(users))
	removed := false
	for _, u := range users {
		if m, ok := u.(map[string]interface{}); ok {
			if name, _ := m["name"].(string); strings.EqualFold(name, userName) {
				removed = true
				continue
			}
		}
		remaining = append(remaining, u)
	}
	if !removed {
		// User is not a member of the role; nothing to revoke.
		return nil
	}
	current["users"] = remaining

	if err := c.updateRole(ctx, role.ID, current); err != nil {
		return fmt.Errorf("failed to revoke role %q from user %q: %w", role.Name, user, err)
	}
	return nil
}

func (c *client) base64Encode() string {
	data := c.username + ":" + c.password
	return b64.StdEncoding.EncodeToString([]byte(data))
}

func (c *client) newRequest(ctx context.Context, method, path string, body interface{}) (*http.Request, error) {
	u, err := c.baseURL.Parse(path)
	if err != nil {
		return nil, err
	}

	var buf io.ReadWriter
	if body != nil {
		buf = new(bytes.Buffer)
		if err := json.NewEncoder(buf).Encode(body); err != nil {
			return nil, err
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, u.String(), buf)
	if err != nil {
		return nil, err
	}

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Basic "+c.base64Encode())

	return req, nil
}

// do executes the request and returns the response along with its (already
// read) body. The body is returned so callers can surface the target system's
// error message on non-2xx responses.
func (c *client) do(req *http.Request, v interface{}) (*http.Response, []byte, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, err
	}

	if v != nil && len(body) > 0 {
		if err := json.Unmarshal(body, v); err != nil {
			return resp, body, err
		}
	}
	return resp, body, nil
}

func isSuccess(statusCode int) bool {
	return statusCode >= 200 && statusCode < 300
}

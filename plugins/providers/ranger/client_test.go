package ranger_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/goto/guardian/mocks"
	"github.com/goto/guardian/plugins/providers/ranger"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/suite"
)

func TestNewClient(t *testing.T) {
	suite.Run(t, new(ClientTestSuite))
}

type ClientTestSuite struct {
	suite.Suite

	mockHTTPClient *mocks.HTTPClient
	client         ranger.RangerClient
	host           string
}

func (s *ClientTestSuite) setup() {
	s.mockHTTPClient = new(mocks.HTTPClient)
	s.host = "http://localhost:6080"

	client, err := ranger.NewClient(&ranger.ClientConfig{
		Username:   "test-username",
		Password:   "test-password",
		Host:       s.host,
		HTTPClient: s.mockHTTPClient,
	})
	s.Require().NoError(err)
	s.client = client
}

func (s *ClientTestSuite) response(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(bytes.NewReader([]byte(body))),
	}
}

func (s *ClientTestSuite) TestNewClient() {
	s.Run("should return error if config is invalid", func() {
		client, err := ranger.NewClient(&ranger.ClientConfig{})
		s.Nil(client)
		s.Error(err)
	})

	s.Run("should return error if host is not a valid url", func() {
		client, err := ranger.NewClient(&ranger.ClientConfig{
			Host:     "invalid-url",
			Username: "u",
			Password: "p",
		})
		s.Nil(client)
		s.Error(err)
	})
}

func (s *ClientTestSuite) TestListRoles() {
	s.Run("should return roles on success", func() {
		s.setup()
		body := `{"roles":[{"id":1,"name":"role-a","description":"first"},{"id":2,"name":"role-b"}]}`
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, body), nil).Once()

		roles, err := s.client.ListRoles(context.Background())
		s.NoError(err)
		s.Len(roles, 2)
		s.Equal("role-a", roles[0].Name)
		s.Equal(int64(2), roles[1].ID)
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should return error on http failure", func() {
		s.setup()
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(nil, errors.New("network error")).Once()

		roles, err := s.client.ListRoles(context.Background())
		s.Nil(roles)
		s.Error(err)
	})

	s.Run("should return error on non-2xx status", func() {
		s.setup()
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusInternalServerError, `{}`), nil).Once()

		roles, err := s.client.ListRoles(context.Background())
		s.Nil(roles)
		s.Error(err)
	})
}

// userFoundBody is a VXUserList response for an existing user resolved by email.
func userFoundBody(email string) string {
	return `{"vXUsers":[{"name":"` + email + `","emailAddress":"` + email + `"}]}`
}

// userNotFoundBody is an empty VXUserList response.
const userNotFoundBody = `{"vXUsers":[]}`

func (s *ClientTestSuite) TestGrantRoleAccess() {
	s.Run("should resolve, add member, and update role on success", func() {
		s.setup()
		var lookup, putReq *http.Request
		// 1: resolve user by email.
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Run(func(args mock.Arguments) { lookup = args.Get(0).(*http.Request) }).
			Return(s.response(http.StatusOK, userFoundBody("user1@example.com")), nil).Once()
		// 2: fetch the full role.
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, `{"id":7,"name":"role-a","description":"d","options":{},"users":[{"name":"other@example.com","isAdmin":false}],"groups":[],"roles":[]}`), nil).Once()
		// 3: write the role back.
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Run(func(args mock.Arguments) { putReq = args.Get(0).(*http.Request) }).
			Return(s.response(http.StatusOK, `{}`), nil).Once()

		err := s.client.GrantRoleAccess(context.Background(), &ranger.Role{ID: 7, Name: "role-a"}, "user1@example.com", true)
		s.NoError(err)
		s.Contains(lookup.URL.Path, "/service/xusers/users")
		s.Equal("user1@example.com", lookup.URL.Query().Get("emailAddress"))
		s.Equal(http.MethodPut, putReq.Method)
		s.Equal("/service/roles/roles/7", putReq.URL.Path)
		body, _ := io.ReadAll(putReq.Body)
		// preserves existing member and adds the new one as admin.
		s.Contains(string(body), "other@example.com")
		s.Contains(string(body), "user1@example.com")
		s.Contains(string(body), `"isAdmin":true`)
		s.Contains(string(body), `"groups":[]`) // untouched fields preserved
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should return ErrUserNotFound and skip grant when email is unknown", func() {
		s.setup()
		// email lookup returns an empty list; no further call should follow.
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userNotFoundBody), nil).Once()

		err := s.client.GrantRoleAccess(context.Background(), &ranger.Role{ID: 7, Name: "role-a"}, "ghost@example.com", false)
		s.ErrorIs(err, ranger.ErrUserNotFound)
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should return error when role update fails", func() {
		s.setup()
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userFoundBody("user1@example.com")), nil).Once() // resolve
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, `{"id":7,"name":"role-a","users":[]}`), nil).Once() // get role
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusBadRequest, `{"msgDesc":"bad"}`), nil).Once() // update fails

		err := s.client.GrantRoleAccess(context.Background(), &ranger.Role{ID: 7}, "user1@example.com", false)
		s.Error(err)
	})
}

func (s *ClientTestSuite) TestRevokeRoleAccess() {
	s.Run("should resolve, remove member, and update role on success", func() {
		s.setup()
		var putReq *http.Request
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userFoundBody("user1@example.com")), nil).Once() // resolve
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, `{"id":9,"name":"role-b","users":[{"name":"user1@example.com","isAdmin":false},{"name":"keep@example.com","isAdmin":false}]}`), nil).Once() // get role
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Run(func(args mock.Arguments) { putReq = args.Get(0).(*http.Request) }).
			Return(s.response(http.StatusOK, `{}`), nil).Once() // update

		err := s.client.RevokeRoleAccess(context.Background(), &ranger.Role{ID: 9, Name: "role-b"}, "user1@example.com")
		s.NoError(err)
		s.Equal(http.MethodPut, putReq.Method)
		s.Equal("/service/roles/roles/9", putReq.URL.Path)
		body, _ := io.ReadAll(putReq.Body)
		s.NotContains(string(body), "user1@example.com") // removed
		s.Contains(string(body), "keep@example.com")     // other member preserved
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should be a no-op when user is unknown in ranger", func() {
		s.setup()
		// resolve returns empty; revoke returns nil without get/update calls.
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userNotFoundBody), nil).Once()

		err := s.client.RevokeRoleAccess(context.Background(), &ranger.Role{ID: 9}, "ghost@example.com")
		s.NoError(err)
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should be a no-op when user is not a member of the role", func() {
		s.setup()
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userFoundBody("user1@example.com")), nil).Once() // resolve
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, `{"id":9,"name":"role-b","users":[{"name":"someone.else@example.com","isAdmin":false}]}`), nil).Once() // get role; user absent

		err := s.client.RevokeRoleAccess(context.Background(), &ranger.Role{ID: 9}, "user1@example.com")
		s.NoError(err)
		s.mockHTTPClient.AssertExpectations(s.T())
	})

	s.Run("should return error when role update fails", func() {
		s.setup()
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, userFoundBody("user1@example.com")), nil).Once() // resolve
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusOK, `{"id":9,"name":"role-b","users":[{"name":"user1@example.com","isAdmin":false}]}`), nil).Once() // get role
		s.mockHTTPClient.On("Do", mock.AnythingOfType("*http.Request")).
			Return(s.response(http.StatusInternalServerError, `{}`), nil).Once() // update fails

		err := s.client.RevokeRoleAccess(context.Background(), &ranger.Role{ID: 9}, "user1@example.com")
		s.Error(err)
	})
}

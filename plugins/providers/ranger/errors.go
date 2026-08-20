package ranger

import "errors"

var (
	ErrInvalidResourceType           = errors.New("invalid resource type")
	ErrInvalidCredentials            = errors.New("invalid credentials type")
	ErrInvalidPermissionType         = errors.New("invalid permission type")
	ErrInvalidPermissionConfig       = errors.New("invalid permission config type")
	ErrUnableToEncryptNilCredentials = errors.New("unable to encrypt nil credentials")
	ErrUnableToDecryptNilCredentials = errors.New("unable to decrypt nil credentials")
	ErrRoleNotFound                  = errors.New("cannot find role with the given name")
	ErrUserNotFound                  = errors.New("user does not exist in ranger")
)

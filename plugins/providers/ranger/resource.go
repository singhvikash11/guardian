package ranger

import (
	"strconv"

	"github.com/goto/guardian/domain"
)

const (
	ResourceTypeRole = "role"
)

// Role represents an Apache Ranger role.
type Role struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (r *Role) FromDomain(res *domain.Resource) error {
	if res.Type != ResourceTypeRole {
		return ErrInvalidResourceType
	}

	id, err := strconv.ParseInt(res.URN, 10, 64)
	if err != nil {
		return err
	}

	r.ID = id
	r.Name = res.Name
	return nil
}

func (r *Role) ToDomain() *domain.Resource {
	details := map[string]interface{}{}
	if r.Description != "" {
		details["description"] = r.Description
	}

	return &domain.Resource{
		Type:    ResourceTypeRole,
		URN:     strconv.FormatInt(r.ID, 10),
		Name:    r.Name,
		Details: details,
	}
}

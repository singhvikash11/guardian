# Design — Apache Ranger Provider

Companion to [ranger_prd.md](./ranger_prd.md). Describes how the Ranger provider
is implemented inside Guardian's provider-plugin framework.

## 1. Where it fits

Guardian talks to every managed system through a **provider plugin** that
implements `providers.Client` (`plugins/providers/client.go`). The plugin is
registered in `internal/server/services.go` and dispatched by provider `type`.
The Ranger plugin lives in `plugins/providers/ranger/` and models the existing
HTTP-based `grafana` provider.

```
Appeal ──► Guardian core ──► provider.Client (ranger) ──HTTP──► Ranger Admin REST
                                     │
                                     └── domain.Resource (type=role) in Postgres
```

## 2. Package layout

| File | Responsibility |
| --- | --- |
| `provider.go` | Implements `providers.Client`: `GetResources`, `GrantAccess`, `RevokeAccess`, `GetRoles`, `GetAccountTypes`, `CreateConfig`. Caches one client per provider URN. |
| `client.go` | `RangerClient` interface + basic-auth HTTP client hitting Ranger `RoleREST`. |
| `config.go` | `Credentials{host, username, password}`, config parse/validate, password encrypt/decrypt. |
| `resource.go` | `Role` model + `ToDomain`/`FromDomain` mapping. |
| `http.go` | `HTTPClient` interface (for test injection). |
| `errors.go` | Sentinel errors. |
| `mocks/` | Generated `RangerClient` mock (mockery). |

## 3. Data model

### Guardian resource
A Ranger role maps to a `domain.Resource`:

| domain.Resource | value |
| --- | --- |
| `Type` | `role` |
| `URN` | Ranger role **id** (numeric, as string) — used to address by-id endpoints |
| `Name` | Ranger role name |
| `Details.description` | Role description (optional) |
| `GlobalURN` | `urn:ranger:<providerURN>:role:<id>` via `utils.GetGlobalURN` |

### Permissions → Guardian roles
Each `role` resource exposes two Guardian roles:

| Guardian permission | Ranger effect |
| --- | --- |
| `member` | user added to role, `isAdmin=false` |
| `admin`  | user added to role, `isAdmin=true` (may manage the role) |

## 4. Credentials & config wiring

Credentials come from the provider config and are decoded with `mapstructure`.
The struct tags are what "enable" reading base URL / user / password from the
config yaml:

```go
type Credentials struct {
    Host     string `json:"host"     mapstructure:"host"     validate:"required,url"`
    Username string `json:"username" mapstructure:"username" validate:"required"`
    Password string `json:"password" mapstructure:"password" validate:"required"`
}
```

- `CreateConfig` validates the credentials + resource/permission config and
  **encrypts** the password (`Credentials.Encrypt`) before it is persisted.
- On use, `getClient` **decrypts** the password and builds a cached
  `RangerClient` keyed by provider URN.

Sample provider config: `plugins/providers/ranger/provider.sample.yaml` and
[ranger.md](./ranger.md).

## 5. Ranger REST mapping

Base path: `{host}/service/roles`. Basic-auth (`username:password`).

| Guardian op | Method & path | Body |
| --- | --- | --- |
| `GetResources` → `ListRoles` | `GET /service/roles/roles` | — (decodes `{ "roles": [...] }`) |
| resolve user (grant & revoke) | `GET /service/xusers/users?emailAddress={email}` | — (decodes `{ "vXUsers": [{ "name", "emailAddress" }] }`) |
| grant/revoke: read role | `GET /service/roles/roles/{id}` | — (full `RangerRole` object) |
| grant/revoke: write role | `PUT /service/roles/roles/{id}` | full `RangerRole` object with modified `users[]` |

**Role membership is a read-modify-write.** Grant and revoke fetch the full
`RangerRole` object, add/remove the resolved user in its `users[]` list, and PUT
the whole object back via the role CRUD endpoint. The object is round-tripped as
a generic map so all other fields (`groups`, `roles`, `options`, etc.) are
preserved untouched.

> Why not `addUsersAndGroups`? The by-id `PUT /service/roles/roles/{id}/addUsersAndGroups`
> sub-resource returns an empty-body 404 on some Ranger builds even though it is
> advertised in the `Allow` header and the caller is `ROLE_SYS_ADMIN`. The role
> CRUD `PUT /service/roles/roles/{id}` is served consistently, so it is used
> instead. Verified end-to-end against a live Ranger (grant → member added, HTTP
> 200; revoke → member removed, HTTP 200).

**Email-based identity.** The appeal `account_id` is an **email address**. Both
grant and revoke first resolve it to the canonical Ranger user `name` via the
`emailAddress` filter (the login `name` is not necessarily the email — e.g.
`vikash.s@rapido.bike` → `Vikash Singh`). Ranger does not auto-create users, so:

- Grant returns `ErrUserNotFound` (clear error, no write) when the email has no
  matching Ranger user.
- Revoke is a no-op when the email is unknown, or when the user is not a member
  of the role — so expiry never blocks.
- Grant is idempotent: an existing member's `isAdmin` flag is updated in place
  rather than duplicated.

Non-2xx responses are surfaced with the Ranger response body included in the
error. `member` → `isAdmin=false`, `admin` → `isAdmin=true` on the `users[]` entry.

## 6. Control flow

**Sync**
```
GetResources(pc)
  → decode+cache client
  → ListRoles()                    GET /service/roles/roles
  → map each Role → domain.Resource (set ProviderType/URN/GlobalURN)
```

**Grant**
```
GrantAccess(pc, grant)
  → validate resource.Type == "role"
  → Role.FromDomain(resource)      (parse URN → role id)
  → for each permission:
       isAdmin := permission == "admin"
       GrantRoleAccess(role, grant.AccountID, isAdmin)
```

**Revoke**
```
RevokeAccess(pc, grant)
  → validate + Role.FromDomain
  → RevokeRoleAccess(role, grant.AccountID)
```

## 7. Error handling

Sentinel errors in `errors.go`: `ErrInvalidResourceType`,
`ErrInvalidCredentials`, `ErrInvalidPermissionType`,
`ErrInvalidPermissionConfig`, `ErrUnableToEncryptNilCredentials`,
`ErrUnableToDecryptNilCredentials`, `ErrRoleNotFound`. HTTP/transport and
non-2xx failures are wrapped with context.

## 8. Testing

- `client_test.go` — `NewClient` validation, `ListRoles`, `GrantRoleAccess`
  (member+admin), `RevokeRoleAccess`, using the shared `mocks.HTTPClient`.
- `provider_test.go` — `GetType`, `GetAccountTypes`, `CreateConfig` (invalid
  creds / invalid resource type / happy path with password encryption),
  `GetResources`, `GrantAccess` (member vs admin → correct `isAdmin`),
  `RevokeAccess`, `GetRoles`, using the generated `mocks.RangerClient`.

## 9. Future work

- Implement `ListAccess` to reconcile Ranger role membership back into Guardian.
- Support `group` account type and nested roles.
- Support Kerberos/SSO authentication.
- Optionally back grant/revoke with the `grant`/`revoke` endpoints for richer
  audit metadata (grantor, clusterName).

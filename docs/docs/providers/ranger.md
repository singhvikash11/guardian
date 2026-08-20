# Apache Ranger

[Apache Ranger](https://ranger.apache.org/) is the central framework to enable,
monitor and manage comprehensive data security across the Hadoop/data platform
(Trino, Hive, HDFS, Kafka, etc.). Guardian integrates with Ranger to manage
**role membership** through the standard appeal workflow.

### Ranger Resources

- **Roles:** a Ranger role is a named grouping of users, groups and other roles
  that Ranger policies reference. Guardian syncs each role as a resource of type
  `role` and manages which users belong to it.

### Ranger Users

**Users** are accounts known to Ranger. Guardian grants a user membership of a
role (as a normal `member` or as an `admin` who can manage the role).

### Access Flow

- A user appeals for a Ranger `role`.
- The appeal `account_id` is the user's **email address**. Guardian resolves the
  matching Ranger user by email (`GET /service/xusers/users?emailAddress=...`)
  before assigning the role. The user must already exist in Ranger (synced via
  usersync); unknown emails are rejected with a clear error.
- On approval Guardian **adds** the resolved user to the role via the Ranger REST API.
- On expiry or revocation Guardian **removes** the user from the role (a no-op if
  the user no longer exists in Ranger).
- Two permission levels are supported per role: `member` and `admin`.

### Authentication

Guardian requires the **host** (base URL), **username** and **password** of a
Ranger admin user that can manage roles. These are supplied in the provider
config `credentials` block and the password is encrypted at rest.

```yaml
. . .
credentials:
  host: http://ranger-admin:6080
  username: admin
  password: admin-password
```

## Configuration

```yaml
type: ranger
urn: my-ranger
labels:
  entity: data-platform
  landscape: prod
credentials:
  host: http://ranger-admin:6080   # Ranger admin base URL
  username: admin                  # Ranger admin user with role-management permission
  password: admin-password         # encrypted at rest by Guardian
appeal:
  allow_permanent_access: false
  allow_active_access_extension_in: "168h" # 7 days; Go duration units only (h/m/s), no "d"
resources:
  - type: role
    policy:
      id: policy_x
      version: 1
    roles:
      - id: member
        name: Member
        description: 'Adds the user as a member of the Ranger role'
        permissions:
          - member
      - id: admin
        name: Admin
        description: 'Adds the user as an admin of the Ranger role'
        permissions:
          - admin
```

### `credentials`

| Fields | Type | Description | Required |
| :--- | :--- | :--- | :--- |
| **`host`** | `string` | Ranger admin base URL. <br/>Example: `http://ranger-admin:6080` | Yes |
| **`username`** | `string` | Ranger admin user with role-management permission. | Yes |
| **`password`** | `string` | Account's password (encrypted at rest). | Yes |

### `RangerResourceType`

- `role` — Ranger role whose user membership is managed by Guardian.

### `RangerResourcePermission`

| Type | Details | Required |
| :--- | :--- | :--- |
| `string` | permission enum: [**`member`**, **`admin`**]. `member` adds the user to the role; `admin` adds the user with role-admin privilege. | Yes |

## Ranger Access Creation

Guardian grants and revokes role membership with a **read-modify-write** on the
Ranger role CRUD endpoint:

1. Resolve the appeal `account_id` (an **email address**) to the canonical Ranger
   user name via `GET /service/xusers/users?emailAddress=...`. The login name is
   not necessarily the email (e.g. `vikash.s@rapido.bike` → `Vikash Singh`).
   Ranger does not auto-create users, so an unknown email fails fast with a clear
   error and no write is attempted.
2. Fetch the full role (`GET /service/roles/roles/{id}`), add or remove the
   resolved user in the role's `users[]` list, and write the whole object back
   (`PUT /service/roles/roles/{id}`). All other fields (groups, nested roles,
   options) are preserved untouched.

Behavior notes:

- **Grant** is idempotent — an existing member is not duplicated; their admin
  flag is updated in place (`member` → `isAdmin=false`, `admin` → `isAdmin=true`).
- **Revoke** is a no-op when the user is unknown to Ranger or is not a member of
  the role, so expiry never blocks.

> Note: the by-id `addUsersAndGroups` / `removeUsersAndGroups` sub-resources are
> not used — they return an empty-body 404 on some Ranger builds even when
> advertised. The role CRUD `PUT /service/roles/roles/{id}` is served
> consistently and is verified end-to-end.

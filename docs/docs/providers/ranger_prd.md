# PRD — Apache Ranger Provider for Guardian

## 1. Overview

Add [Apache Ranger](https://ranger.apache.org/) as a first-class Guardian
provider so that access to **Ranger roles** can be requested, approved, granted,
and revoked through Guardian's standard appeal workflow — the same way Guardian
already manages GCS buckets, Grafana dashboards, BigQuery datasets, etc.

Apache Ranger is the central authorization system for the Hadoop/data stack
(Trino, Hive, HDFS, Kafka, etc.). A **Ranger role** is a named grouping of
users/groups/roles that policies reference. Managing role membership today is a
manual, un-audited admin action. This provider brings that under Guardian's
policy + approval + audit + auto-expiry umbrella.

## 2. Goals

- Register a Ranger instance as a Guardian provider using **host, username,
  password** credentials.
- Sync Ranger **roles** into Guardian as resources of type `role`.
- Let a user appeal for membership of a role; on approval Guardian **adds the
  user** to the Ranger role (`member` or `admin`).
- On expiry/revocation Guardian **removes the user** from the role.
- Reuse Guardian's existing policy, approval, notification, and expiry machinery.

## 3. Non-Goals

- Managing Ranger **policies**, services, or zones (only roles are in scope).
- Managing **group** or **nested-role** membership (only individual users).
- Creating/deleting Ranger roles from Guardian (roles are managed in Ranger;
  Guardian only reads them and manages their user membership).
- Listing existing access back into Guardian (`ListAccess`) — deferred.

## 4. Users & Use Cases

| Persona | Use case |
| --- | --- |
| Data analyst | Appeals for time-boxed membership of a Ranger role that unlocks a Trino/Hive dataset. |
| Data platform admin | Defines the Guardian policy and approval steps for each role; no longer edits Ranger membership by hand. |
| Security / auditor | Gets a full audit trail (who, why, approved-by, expiry) for every role-membership change. |

## 5. Functional Requirements

1. **Provider registration** — accept a provider config with `type: ranger` and
   credentials `{ host, username, password }`. Password is encrypted at rest.
2. **Resource sync** — `GetResources` calls Ranger `GET /service/roles/roles`
   and maps each role to a Guardian resource `{ type: role, urn: <role id>,
   name: <role name> }`.
3. **Grant access** — on approved appeal, add the requesting user to the role:
   - permission `member` → user added as a normal member.
   - permission `admin`  → user added with role-admin privilege.
4. **Revoke access** — on expiry/manual revoke, remove the user from the role.
5. **Account types** — only `user` is supported.
6. **Roles/permissions** — each `role` resource exposes two Guardian roles:
   `member` and `admin`.

## 6. Credentials / Configuration

Ranger connection details are supplied in the **provider config** (registered via
`guardian provider create --file <config>.yaml`), not the Guardian server
`config.yaml`. Guardian reads three credential fields:

| Field | Config key | Required | Description |
| --- | --- | --- | --- |
| Base URL | `credentials.host` | Yes | Ranger admin base URL, e.g. `http://ranger-admin:6080` |
| User | `credentials.username` | Yes | Ranger admin user with role-management permission |
| Password | `credentials.password` | Yes | Password for the admin user (encrypted at rest) |

See [ranger_design.md](./ranger_design.md) for the request/response mapping and
[ranger.md](./ranger.md) for the full sample config.

## 7. Success Metrics

- Role-membership changes flow exclusively through Guardian (no manual Ranger UI
  edits) for onboarded roles.
- 100% of granted role memberships auto-expire per policy.
- Every membership change has a Guardian audit record.

## 8. Assumptions & Risks

- **Ranger API version** — grant/revoke uses the `RoleREST`
  `addUsersAndGroups` / `removeUsersAndGroups` endpoints with the current
  `RoleUsersGroupsRequest` body shape. Older Ranger (2.x) may differ; this is
  isolated to two client methods.
- **Credentials** — assumes a Ranger local/admin account; SSO/Kerberos auth is
  out of scope for v1.
- **Idempotency** — Ranger add/remove are treated as idempotent; re-granting an
  existing member is a no-op on Ranger's side.

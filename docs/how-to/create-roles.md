---
myst:
  html_meta:
    description: "Create and manage MongoDB roles using Data Integrator GROUP entities, inherited roles, and resource-specific permissions."
---

(create-roles)=
# How to create MongoDB roles with Data Integrator

Use the Data Integrator charm to request a `GROUP` entity from Charmed MongoDB. MongoDB represents this entity as a role in the `admin` database. The role can inherit permissions and grant additional privileges on specific databases or collections.

A `GROUP` request creates a role without a login user or password. Authentication remains separate; see {ref}`enable-oidc` and {ref}`enable-ldap` for external authentication.

## Prerequisites

You'll need:

* A deployed Charmed MongoDB replica set or sharded cluster with support for `GROUP` entities.
* A Data Integrator revision that supports `entity-type`, `extra-group-roles`, `entity-permissions`, and `requested-entities-secret`.
* A Juju controller with secrets support.

Run the following commands in the MongoDB model. Use a separate Data Integrator application for each role you want to manage.

## Choose the role name

This example creates a role named `analytics` with access to the `app` database.

The role name must be available: it cannot be a MongoDB built-in role, an internal charm role, a role managed by another relation, or a role that already exists in MongoDB. Existing roles cannot be adopted by a new relation.

For externally authenticated groups, the required name depends on the authentication method:

| Authentication | Required MongoDB role name |
| --- | --- |
| OIDC | `oauth/<group-name>`, for example `oauth/analytics` |
| LDAP | The exact group Distinguished Name (DN), for example `ou=superheroes,ou=users,dc=glauth,dc=com` |

```{note}
Data Integrator currently reads the requested role name from a key in `requested-entities-secret`. [Juju restricts secret keys](https://canonical.com/juju/docs/ops/latest/_modules/ops/model/) to lowercase letters, digits, and single hyphens, starting with a letter and containing at least three characters. Consequently, this mechanism cannot currently express OIDC role names containing `/` or LDAP DNs containing `=` and `,`. Use the manual role-creation examples in the authentication guides for those names.
```

## Deploy and configure Data Integrator

Deploy Data Integrator in the same model as your MongoDB application or Mongos router:

```shell
juju deploy data-integrator role-integrator --channel edge \
  --config database-name=app \
  --config entity-type=GROUP \
  --config extra-group-roles=default
```

`extra-group-roles=default` grants the new role the MongoDB `readWrite` and `enableSharding` roles on `app`. These are inherited permissions; `database-name` selects their target database, while the custom role itself is created in `admin`.

Create a secret containing one entry. Its key is the requested role name and its value is the literal string `None`. No password is created for a `GROUP` entity:

```shell
juju add-secret analytics-role analytics=None
```

Copy the returned secret URI, including the `secret:` prefix, grant it to Data Integrator, and configure the application to use it:

```shell
juju grant-secret analytics-role role-integrator
juju config role-integrator requested-entities-secret=<secret-uri>
```

Configure the entity type, name, and permissions before creating the integration. Explicit `entity-type=USER` requests are not supported by MongoDB; leave `entity-type` unset when using the ordinary client-user workflow.

## Integrate with MongoDB

For a replica set, integrate Data Integrator with MongoDB:

````{tab-set}
```{tab-item} VM
:sync: vm

    juju integrate role-integrator:mongodb mongodb:database
```

```{tab-item} K8s
:sync: k8s

    juju integrate role-integrator:mongodb mongodb-k8s:database
```
````

For a sharded cluster, use a Mongos router already integrated with the config server. See {ref}`manage-client-connections` for deploying and integrating routers.

````{tab-set}
```{tab-item} VM
:sync: vm

    juju integrate role-integrator:mongos mongos:mongos_proxy

The VM Mongos charm is subordinate to Data Integrator and forwards the role request to the config server.
```

```{tab-item} K8s
:sync: k8s

    juju integrate role-integrator:mongodb mongos-k8s:mongos_proxy
```
````

Do not integrate Data Integrator directly with a shard. Wait for the applications to become active:

```shell
juju status --watch 5s
juju run role-integrator/leader get-credentials
```

The action returns the confirmed `entity-name` along with connection metadata. A `GROUP` entity has no login password.

To inspect the role, connect as a MongoDB administrator to the replica set or through a Mongos router and run:

```javascript
db.getSiblingDB("admin").getRole("analytics", {showPrivileges: true})
```

## Add resource-specific privileges

To grant additional privileges, set `entity-permissions` before integrating Data Integrator. Its value is a JSON array:

```shell
juju config role-integrator entity-permissions='[{"resource_name":"reports","resource_type":"collection","privileges":["find"]}]'
```

Each entry defines a resource and its MongoDB privilege actions:

| Field | Meaning |
| --- | --- |
| `resource_type` | `collection` or `database` |
| `resource_name` | For `collection`, the collection in `database-name`. For `database`, the database name; an empty string uses `database-name`. |
| `privileges` | A nonempty list of MongoDB actions, such as `find`, `insert`, or `update` |

The example grants `find` on `app.reports`. These privileges are added to the inherited permissions from `extra-group-roles`: they do not restrict them. With `extra-group-roles=default`, the role still has read and write access throughout `app`. Leaving `extra-group-roles` empty also selects `default`.

For example, to target all collections in another database, use:

```json
[
  {
    "resource_name": "reporting",
    "resource_type": "database",
    "privileges": ["find"]
  }
]
```

## Change or remove a role

To change the requested name, entity type, database, or inherited roles, remove the Data Integrator relation, update its configuration, and recreate the relation using the commands above. Removing the relation drops the role and revokes the access it grants. Plan for this interruption before replacing a role in use.

The MongoDB provider supports replacing `entity-permissions` when its client publishes a permissions-change event. If your Data Integrator revision does not publish changes on an existing relation, remove and recreate the relation to apply the new configuration.

For example, remove the replica-set integration with:

````{tab-set}
```{tab-item} VM
:sync: vm

    juju remove-relation role-integrator:mongodb mongodb:database
```

```{tab-item} K8s
:sync: k8s

    juju remove-relation role-integrator:mongodb mongodb-k8s:database
```
````

For a sharded deployment, remove the corresponding Data Integrator-to-Mongos relation instead.

If the application reports an unavailable entity name, choose a name that is neither reserved nor already present. If it reports invalid entity permissions, check the JSON structure, resource types, and MongoDB action names before recreating the relation.

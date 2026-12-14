---
myst:
  html_meta:
    description: "Enable OIDC authentication for Charmed MongoDB replica sets and sharded clusters using an OAuth provider and group-based roles."
---

(enable-oidc)=
# How to enable OIDC authentication

OIDC (OpenID Connect) allows applications to authenticate to Charmed MongoDB using access tokens from an external identity provider. MongoDB validates the tokens and grants permissions through roles that match the identity provider's groups.

This guide uses [Authentik](https://charmhub.io/authentik-server) as the identity provider and PyMongo as the client. The charm supports machine-to-machine authentication with the `client_credentials` grant. Interactive browser login is not enabled.

```{caution}
LDAP and OIDC are mutually exclusive. If LDAP is enabled, follow {ref}`enable-ldap` to remove its integrations before enabling OIDC.
```

## Prerequisites

You'll need:

````{tab-set}
```{tab-item} VM
:sync: vm

You'll need:
* Charmed MongoDB - Revision X or higher
* Charmed Mongos - Revision X or higher
* A Kubernetes Juju controller
```

```{tab-item} K8s
:sync: k8s

You'll need:
* Charmed MongoDB K8s - Revision X or higher
* Charmed Mongos - Revision X or higher

```
````

* Python with an OIDC-capable version of PyMongo, and `curl` and `jq` on your client machine.


## Deploy Authentik on Kubernetes

Charmed Authentik runs on Kubernetes, so deploy the solution in Kubernetes Juju models.

Follow [Getting started with Charmed Authentik](https://canonical-identity.readthedocs-hosted.com/authentik/tutorial/getting-started/) to deploy the solution. The tutorial creates two Kubernetes models: `authentik` for the identity applications and `core` for the shared database, ingress, and certificate authority. Wait until the applications are active and idle, and ensure the ingress address is reachable from Charmed-MongoDB applications and your client machine.

To make this deployment available to Charmed MongoDB, expose these two offers:

```shell
juju offer -m <k8s-controller>:authentik authentik-server:oauth authentik-oauth
juju offer -m <k8s-controller>:core self-signed-certificates:send-ca-cert authentik-ca
```

The offers provide the two interfaces used to integrate the charmed solution:

| Offer | Source | Purpose |
| --- | --- | --- |
| `authentik-oauth` | `authentik-server:oauth` in the `authentik` model | Registers MongoDB as an OAuth client and supplies the identity provider's endpoints and client credentials. |
| `authentik-ca` | `self-signed-certificates:send-ca-cert` in the `core` model | Supplies the CA certificate needed to trust Authentik's HTTPS endpoint. |

```{caution}
The Authentik tutorial uses self-signed certificates for testing. For production, use a certificate provider appropriate to your environment. See the [TLS certificate providers on Charmhub](https://charmhub.io/?q=tls-certificates).
```

## Make the provider available to MongoDB

For both VM and Kubernetes deployments, switch to the MongoDB model and consume the two offers. Replace `<owner>` with the offer owner's Juju username:

```shell
juju switch <mongodb-controller>:<mongodb-model>
juju consume <k8s-controller>:<owner>/authentik.oauth
juju consume <k8s-controller>:<owner>/core.send-ca-cert
```

These commands make the remote services available in the MongoDB model as `authentik-oauth` and `authentik-ca`. Set their names for the remaining commands:

```shell
OAUTH_PROVIDER=authentik.oauth
OAUTH_CA_PROVIDER=core.send-ca-cert
```

In the MongoDB model, set `MONGODB_APP` to your replica-set application name (`mongodb` on machines or `mongodb-k8s` on Kubernetes), or to your config-server application name for a sharded cluster:

```shell
MONGODB_APP=<mongodb-or-config-server-application>
juju integrate "$MONGODB_APP":oauth "$OAUTH_PROVIDER"
juju integrate "$MONGODB_APP":oauth-certificate-transfer "$OAUTH_CA_PROVIDER"
```

The `oauth-certificate-transfer` relation supplies the CA used to verify the identity provider's HTTPS certificate. It is optional when that certificate is already trusted by the workloads' system trust stores. It does not configure TLS for client connections to MongoDB. See {ref}`enable-tls` for that configuration.


## Configure the identity provider

In the `authentik` model, retrieve the initial Authentik administrator credentials:

```shell
juju run -m <k8s-controller>:authentik authentik-server/leader get-bootstrap-admin-credentials
```

Sign in to Authentik through its ingress URL. In the administration interface:

1. Create a group named `analytics`.
2. Create a service account named `mongodb-client`, add it to `analytics`, and create an app password for it. Save the app password for the token request below.
3. Find the OAuth2 provider created by the MongoDB integration. Record its **Client ID**, **OpenID Configuration URL**, and **Token URL**.
4. Ensure this provider has an RSA signing key selected. If necessary, generate an RSA certificate/key pair in Authentik and select it as the provider's signing key.
5. Ensure the provider's selected scope mappings include a mapping for `profile` that returns the account's group names in a `groups` claim. If a custom mapping is needed, use scope name `profile` and this expression:

   ```python
   return {"groups": [group.name for group in request.user.ak_groups.all()]}
   ```

The access token must contain these claims:

| Claim | Required value |
| --- | --- |
| `iss` | The HTTPS issuer advertised through the OAuth relation and discovery document |
| `aud` | The Client ID registered by the MongoDB integration |
| `sub` | The authenticated account's identifier |
| `groups` | A list containing `analytics` for this example |

Use the provider created by the integration: a token issued for another OAuth client will have the wrong audience. The charm fixes the authentication name prefix to `oauth` and the authorization claim to `groups`.

## Create MongoDB roles

See {ref}`create-roles` for managing roles with Data Integrator and the current limitation on external group names. OIDC requires a role named `oauth/<group-name>`; while Data Integrator cannot request names containing `/`, create the role manually as shown below.

Connect with an administrator account to your replica set, or through a Mongos router for a sharded cluster. Create a role in the `admin` database whose name is `oauth/<group-name>`:

```javascript
db.getSiblingDB("admin").createRole({
  role: "oauth/analytics",
  privileges: [],
  roles: [{role: "readWrite", db: "app"}]
})
```

This grants members of `analytics` read and write access to the `app` database. Create additional roles with the same prefix for other groups as needed. You do not need to create a MongoDB user for each OIDC account.

## Obtain an access token

On your client machine, set the Client ID and Token URL recorded in Authentik:

```shell
CLIENT_ID=<registered-client-id>
TOKEN_ENDPOINT=<https-token-url>
read -rsp 'Authentik app password: ' APP_PASSWORD
echo
```

For this self-signed example, obtain the issuing CA's public certificate from your certificate administrator and save it locally as `issuer-ca.pem`. Request a token using [Authentik's machine-to-machine flow](https://docs.goauthentik.io/add-secure-apps/providers/oauth2/machine_to_machine/):

```shell
TOKEN_RESPONSE=$(curl --fail-with-body --silent --show-error \
  --cacert issuer-ca.pem \
  --data-urlencode grant_type=client_credentials \
  --data-urlencode "client_id=$CLIENT_ID" \
  --data-urlencode username=mongodb-client \
  --data-urlencode "password=$APP_PASSWORD" \
  --data-urlencode 'scope=openid profile' \
  "$TOKEN_ENDPOINT")
export OIDC_ACCESS_TOKEN=$(printf '%s' "$TOKEN_RESPONSE" | jq -er '.access_token')
unset APP_PASSWORD TOKEN_RESPONSE
```

If the issuer uses a certificate trusted by your client machine, omit `--cacert issuer-ca.pem`.

## Connect with PyMongo

Set `MONGODB_URI` to the reachable replica-set or Mongos connection URI, including the TLS settings required by your deployment. For example:

```shell
export MONGODB_URI='mongodb://<host>:<port>/app?tls=true&tlsCAFile=/path/to/mongodb-ca.pem'
```

The MongoDB CA certificate verifies the database server; it can differ from the identity provider's CA. A VM Mongos router must have external connectivity enabled to accept TCP connections; see {ref}`manage-client-connections`.

Run the following Python code to supply the access token through an OIDC callback and verify access:

```python
import os

from pymongo import MongoClient
from pymongo.auth_oidc import OIDCCallback, OIDCCallbackResult


class TokenCallback(OIDCCallback):
    def fetch(self, context):
        return OIDCCallbackResult(access_token=os.environ["OIDC_ACCESS_TOKEN"])


with MongoClient(
    os.environ["MONGODB_URI"],
    authSource="$external",
    authMechanism="MONGODB-OIDC",
    authMechanismProperties={"OIDC_CALLBACK": TokenCallback()},
) as client:
    client.app.reports.insert_one({"message": "OIDC authentication succeeded"})
    print(client.app.reports.find_one())
```

The inserted document confirms both authentication and the `readWrite` permission. This example uses a previously obtained token; a long-running application must obtain fresh tokens when they expire.

## Disable OIDC

In the MongoDB model, remove the OAuth relation and, if present, its CA relation:

```shell
juju remove-relation "$MONGODB_APP":oauth "$OAUTH_PROVIDER":oauth
juju remove-relation "$MONGODB_APP":oauth-certificate-transfer "$OAUTH_CA_PROVIDER":send-ca-cert
```

Wait for the configuration changes to finish. For sharded clusters, the config server also withdraws OIDC settings from its Mongos routers. Existing SCRAM authentication remains available.

## Troubleshoot authentication

| Symptom | Check |
| --- | --- |
| Issuer TLS error | The issuer uses HTTPS and its issuing CA is supplied through `oauth-certificate-transfer` or trusted by the system. |
| Issuer unreachable | The discovery and signing-key endpoints resolve and are reachable from MongoDB and its routers. |
| Invalid discovery metadata | The discovery document matches the issuer and endpoints advertised by the OAuth provider. |
| Missing OAuth relation | A CA relation exists without its corresponding `oauth` relation. Add OAuth or remove the unused CA relation. |
| LDAP/OIDC conflict | Remove the LDAP integrations before enabling OIDC. |
| Client authentication failure | The token is unexpired, signed with the provider's published key, and has the expected issuer and Client ID audience. |
| Operation unauthorized | The token includes the expected group and an `oauth/<group-name>` role exists in `admin` with the required privileges. |

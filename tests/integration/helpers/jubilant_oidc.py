#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Helpers for deploying OIDC providers in integration tests."""

import json
from collections.abc import Iterator
from contextlib import contextmanager
from tempfile import NamedTemporaryFile
from urllib.parse import urljoin

import jubilant
import requests
from pymongo import MongoClient
from pymongo.auth_oidc import OIDCCallback, OIDCCallbackContext, OIDCCallbackResult
from yaml import safe_load

from tests.integration.helpers.constants import (
    CHARMED_OPERATOR_USERNAME,
    DEPLOYMENT_TIMEOUT,
    JAMMY_BASE,
    MONGOD_PORT,
    TLS_CERTIFICATES_APP_NAME,
    TLS_CERTIFICATES_BASE,
    TLS_CERTIFICATES_CHANNEL,
)
from tests.integration.helpers.continuous_writes_helpers import replica_set_primary
from tests.integration.helpers.jubilant_common import (
    execute_on_mongod,
    find_leader,
    get_application_relation_data,
    get_ip_from_unit,
    get_password,
    mongodb_config_path,
    mongos_config_path,
    read_remote_file,
    unit_has_file,
    unit_uri,
)
from tests.integration.helpers.jubilant_mongos import generate_mongos_uri
from tests.integration.helpers.status_helpers import are_apps_active_and_agents_idle
from tests.integration.helpers.types import Substrate

AUTHENTIK_SERVER_APP_NAME = "authentik-server"
AUTHENTIK_WORKER_APP_NAME = "authentik-worker"
AUTHENTIK_CHANNEL = "latest/edge"
POSTGRESQL_APP_NAME = "postgresql-k8s"
TRAEFIK_APP_NAME = "traefik-k8s"
OAUTH_OFFER = "authentik-oauth"
OAUTH_CERT_OFFER = "authentik-ca"
ENDPOINT_OAUTH = "oauth"
ENDPOINT_OAUTH_CERT = "oauth-certificate-transfer"
ENDPOINT_OAUTH_CERT_PROVIDER = "send-ca-cert"


def deploy_authentik(juju_k8s_model: jubilant.Juju) -> None:
    """Deploy Authentik and its database, ingress and certificate provider."""
    juju_k8s_model.deploy(
        POSTGRESQL_APP_NAME,
        channel="14/stable",
        base=JAMMY_BASE,
        trust=True,
        config={"profile": "testing"},
    )
    juju_k8s_model.deploy(AUTHENTIK_SERVER_APP_NAME, channel=AUTHENTIK_CHANNEL, trust=True)
    juju_k8s_model.deploy(AUTHENTIK_WORKER_APP_NAME, channel=AUTHENTIK_CHANNEL, trust=True)
    juju_k8s_model.deploy(TRAEFIK_APP_NAME, channel="latest/stable", trust=True)
    juju_k8s_model.deploy(
        TLS_CERTIFICATES_APP_NAME,
        channel=TLS_CERTIFICATES_CHANNEL,
        base=TLS_CERTIFICATES_BASE,
    )

    juju_k8s_model.integrate(
        f"{AUTHENTIK_SERVER_APP_NAME}:pg-database", f"{POSTGRESQL_APP_NAME}:database"
    )
    juju_k8s_model.integrate(
        f"{AUTHENTIK_SERVER_APP_NAME}:authentik-cluster",
        AUTHENTIK_WORKER_APP_NAME,
    )
    juju_k8s_model.integrate(f"{AUTHENTIK_SERVER_APP_NAME}:traefik-route", TRAEFIK_APP_NAME)
    juju_k8s_model.integrate(
        f"{TRAEFIK_APP_NAME}:certificates", f"{TLS_CERTIFICATES_APP_NAME}:certificates"
    )

    juju_k8s_model.wait(
        lambda status: jubilant.all_active(status, POSTGRESQL_APP_NAME)
        and are_apps_active_and_agents_idle(
            status,
            AUTHENTIK_SERVER_APP_NAME,
            AUTHENTIK_WORKER_APP_NAME,
            TRAEFIK_APP_NAME,
            TLS_CERTIFICATES_APP_NAME,
            idle_period=30,
            unit_count=1,
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )


def consume_authentik_offers(juju: jubilant.Juju, juju_k8s_model: jubilant.Juju) -> None:
    """Offer Authentik and its CA provider, then consume both in the MongoDB model."""
    juju_k8s_model.offer(app=AUTHENTIK_SERVER_APP_NAME, endpoint=ENDPOINT_OAUTH, name=OAUTH_OFFER)
    juju_k8s_model.offer(
        app=TLS_CERTIFICATES_APP_NAME,
        endpoint=ENDPOINT_OAUTH_CERT_PROVIDER,
        name=OAUTH_CERT_OFFER,
    )

    assert juju_k8s_model.model
    provider_model = juju_k8s_model.model.split(":")[-1]
    juju.consume(f"{provider_model}.{OAUTH_OFFER}")
    juju.consume(f"{provider_model}.{OAUTH_CERT_OFFER}")


def teardown_authentik_offers(juju: jubilant.Juju, juju_k8s_model: jubilant.Juju) -> None:
    """Remove consumed applications and the Authentik and CA offers."""
    assert juju_k8s_model.model
    provider_model = juju_k8s_model.model.split(":")[-1]
    juju.cli("remove-saas", OAUTH_OFFER)
    juju.cli("remove-saas", OAUTH_CERT_OFFER)
    juju_k8s_model.cli(
        "remove-offer",
        f"admin/{provider_model}.{OAUTH_OFFER}",
        "--force",
        "--yes",
        include_model=False,
    )
    juju_k8s_model.cli(
        "remove-offer",
        f"admin/{provider_model}.{OAUTH_CERT_OFFER}",
        "--force",
        "--yes",
        include_model=False,
    )


def create_mongodb_oidc_role(
    juju: jubilant.Juju,
    substrate: Substrate,
    app_name: str,
    mongos: bool = False,
    tls: bool = False,
) -> None:
    """Create the oauth/analytics role in admin for the analytics OIDC group."""
    _, leader_unit_info = find_leader(juju=juju, app_name=app_name)
    password = get_password(juju, app_name=app_name, username=CHARMED_OPERATOR_USERNAME)
    ip_address = get_ip_from_unit(substrate=substrate, unit_info=leader_unit_info)
    uri = unit_uri(
        username=CHARMED_OPERATOR_USERNAME,
        password=password,
        ip_address=ip_address,
        replica_set=app_name,
        mongos=mongos,
    )

    result = execute_on_mongod(
        juju,
        substrate,
        app_name,
        uri=uri,
        command=(
            "db.getSiblingDB('admin').createRole({"
            "  role: 'oauth/analytics',"
            "  privileges: [{"
            "    resource: {db: 'app', collection: 'reports'},"
            "    actions: ['find']"
            "  }],"
            "  roles: [{role: 'readWrite', db: 'app'}]"
            "})"
        ),
        tls=tls,
    )
    assert result.succeeded, (
        f"Failed to create the oauth/analytics role "
        f"(return_code={result.return_code}, stdout={result.stdout!r}, stderr={result.stderr!r})"
    )


class OIDCTokenCallback(OIDCCallback):
    """Supply the test user's existing access token to PyMongo."""

    def __init__(self, access_token: str):
        self._access_token = access_token

    def fetch(self, context: OIDCCallbackContext) -> OIDCCallbackResult:
        """Return the token for this short-lived integration-test connection."""
        return OIDCCallbackResult(access_token=self._access_token)


def generate_mongodb_oidc_client(
    juju: jubilant.Juju,
    substrate: Substrate,
    app_name: str,
    access_token: str,
    database: str = "app",
    mongos: bool = False,
    external: bool = False,
) -> MongoClient:
    """Connect directly to the replica-set primary or a router using an OIDC token.

    On lxd, mongos only binds to a unix socket (no TCP listener) unless external connectivity
    is enabled. mongod always binds TCP, regardless of substrate.
    """
    if mongos:
        unit_info = next(iter(juju.status().get_units(app_name).values()))
        base_uri = generate_mongos_uri(
            juju, substrate, app_name, auth=False, external=external, mongos_unit_status=unit_info
        )
    else:
        _, unit_info = replica_set_primary(juju, substrate, app_name)
        base_uri = f"mongodb://{get_ip_from_unit(substrate, unit_info)}:{MONGOD_PORT}"

    return MongoClient(
        f"{base_uri}/{database}",
        authSource="$external",
        authMechanism="MONGODB-OIDC",
        authMechanismProperties={"OIDC_CALLBACK": OIDCTokenCallback(access_token)},
        directConnection=True,
        serverSelectionTimeoutMS=30000,
    )


class _AuthentikClient(requests.Session):
    """A `requests.Session` bound to Authentik's API base URL with a default timeout."""

    def __init__(self, base_url: str, timeout: float = 30) -> None:
        super().__init__()
        self._base_url = base_url
        self._timeout = timeout
        self.trust_env = False

    def request(self, method: str, url: str, *args, **kwargs) -> requests.Response:
        """Join relative `url` against `base_url` and apply the default timeout."""
        kwargs.setdefault("timeout", self._timeout)
        return super().request(method, urljoin(self._base_url, url), *args, **kwargs)

    def create_group(self, group_name: str) -> str:
        """Create a non-administrator group and return its ID."""
        group = self.post("core/groups/", json={"name": group_name, "is_superuser": False})
        group.raise_for_status()
        return group.json()["pk"]

    def create_user(self, username: str, group_id: str) -> int:
        """Create a service account in the given group and return its user ID."""
        user = self.post(
            "core/users/",
            json={
                "username": username,
                "name": username,
                "is_active": True,
                "type": "service_account",
                "path": "users",
                "groups": [group_id],
            },
        )
        user.raise_for_status()
        user_data = user.json()
        assert group_id in user_data["groups"], "Authentik user is missing its OIDC group"
        return user_data["pk"]

    def create_app_password(self, user_id: int, username: str) -> str:
        """Create an expiring app password for the service account and return its value."""
        identifier = f"mongodb-{username}"
        password_token = self.post(
            "core/tokens/",
            json={
                "identifier": identifier,
                "user": user_id,
                "intent": "app_password",
                "expiring": True,
            },
        )
        password_token.raise_for_status()
        key = self.get(f"core/tokens/{identifier}/view_key/")
        key.raise_for_status()
        return key.json()["key"]


@contextmanager
def _authentik_admin_client(juju_k8s_model: jubilant.Juju) -> Iterator[_AuthentikClient]:
    """Open an Authentik API client using the bootstrap administrator token."""
    leader, unit_info = find_leader(juju_k8s_model, AUTHENTIK_SERVER_APP_NAME)
    credentials = juju_k8s_model.run(leader, "get-bootstrap-admin-credentials")
    assert credentials.status == "completed", "Failed to retrieve Authentik admin credentials"
    token = credentials.results["bootstrap-token"]
    with _AuthentikClient(f"http://{unit_info.address}:9000/api/v3/") as client:
        client.headers["Authorization"] = f"Bearer {token}"
        yield client


def create_authentik_user_and_group(
    juju_k8s_model: jubilant.Juju,
    username: str = "oidc-test-user",
    group_name: str = "analytics",
) -> tuple[int, str]:
    """Create the user, authorization group and app password.

    Returns:
        tuple[int, str]: The Authentik user ID and the app password.
    """
    with _authentik_admin_client(juju_k8s_model) as client:
        group_id = client.create_group(group_name)
        user_id = client.create_user(username, group_id)
        password = client.create_app_password(user_id, username)
        return user_id, password


# TODO: remove when https://github.com/canonical/authentik-server-operator/issues/138 is fixed
# This is workaround for a bug in the Authentik operator that prevents the MongoDB OIDC provider
# from using the default signing key.
def configure_authentik_signing_key(
    juju: jubilant.Juju, juju_k8s_model: jubilant.Juju, app_name: str
) -> None:
    """Assign a dedicated RSA signing key to the MongoDB OAuth2 provider in Authentik.

    This only touches Authentik (through its own admin API, in juju_k8s_model);
    it does not configure or restart MongoDB
    """
    client_id = get_application_relation_data(juju, app_name, ENDPOINT_OAUTH, "client_id")
    assert client_id, "OAuth relation is missing the client ID"
    with _authentik_admin_client(juju_k8s_model) as client:
        providers = client.get("providers/oauth2/", params={"client_id": client_id})
        providers.raise_for_status()
        matches = providers.json()["results"]
        assert len(matches) == 1, "Expected one Authentik provider for the MongoDB client ID"
        provider = matches[0]

        keys = client.get("crypto/certificatekeypairs/", params={"name": "mongodb-oidc-signing"})
        keys.raise_for_status()
        signing_keys = keys.json()["results"]
        if signing_keys:
            signing_key = signing_keys[0]
        else:
            generated = client.post(
                "crypto/certificatekeypairs/generate/",
                json={
                    "common_name": "mongodb-oidc-signing",
                    "validity_days": 365,
                    "alg": "rsa",
                },
            )
            generated.raise_for_status()
            signing_key = generated.json()

        updated = client.patch(
            f"providers/oauth2/{provider['pk']}/",
            json={"signing_key": signing_key["pk"]},
        )
        updated.raise_for_status()
        assert updated.json()["signing_key"] == signing_key["pk"]


def get_authentik_app_password(juju_k8s_model: jubilant.Juju, username: str) -> str:
    """Retrieve the app password created during the identity setup test."""
    with _authentik_admin_client(juju_k8s_model) as client:
        key = client.get(f"core/tokens/mongodb-{username}/view_key/")
        key.raise_for_status()
        return key.json()["key"]


def oauth_ca_dir(substrate: Substrate) -> str:
    """Return the directory containing the OAuth CA bundle in the MongoDB workload."""
    return (
        "/var/snap/charmed-mongodb/current/etc/oauth/certs"
        if substrate == Substrate.lxd
        else "/etc/oauth/certs"
    )


def oauth_ca_path(substrate: Substrate) -> str:
    """Return the OAuth CA bundle path in the MongoDB workload."""
    return f"{oauth_ca_dir(substrate)}/oauth-ca.crt"


def get_oauth_ca(
    juju: jubilant.Juju, substrate: Substrate, app_name: str, container: str = "mongod"
) -> str:
    """Read the OAuth CA bundle from the MongoDB leader's workload filesystem."""
    return read_remote_file(
        juju, substrate, f"{app_name}/leader", oauth_ca_path(substrate), container=container
    )


def _config_path(substrate: Substrate, container: str) -> str:
    """Return the mongos or mongod configuration file path for `container`."""
    return (
        mongos_config_path(substrate) if container == "mongos" else mongodb_config_path(substrate)
    )


def assert_not_oidc_identity_provider(
    juju: jubilant.Juju, substrate: Substrate, unit: str, container: str = "mongod"
) -> None:
    """Assert that this unit's mongod/mongos config no longer advertises OIDC authentication."""
    configuration = safe_load(
        read_remote_file(
            juju, substrate, unit, _config_path(substrate, container), container=container
        )
    )
    set_parameter = configuration.get("setParameter", {})
    assert (
        "oidcIdentityProviders" not in set_parameter
    ), f"{unit} still has an OIDC identity provider configured"
    assert "MONGODB-OIDC" not in set_parameter.get(
        "authenticationMechanisms", ""
    ), f"{unit} still allows the MONGODB-OIDC authentication mechanism"


def assert_not_oidc_ca_file(
    juju: jubilant.Juju, substrate: Substrate, unit: str, container: str = "mongod"
) -> None:
    """Assert that this unit does not have the OAuth CA bundle written locally."""
    assert not unit_has_file(
        juju, substrate, unit, oauth_ca_dir(substrate), "oauth-ca.crt", container=container
    ), f"{unit} still has the OAuth CA file written locally"


def assert_not_oidc_ca_reference_in_config(
    juju: jubilant.Juju, substrate: Substrate, unit: str, container: str = "mongod"
) -> None:
    """Assert that this unit's configured OIDC provider no longer references a serverCAFile.

    If OIDC isn't configured at all (no `oidcIdentityProviders` entry), there
    is nothing to reference a CA, so this passes rather than failing on a
    missing key.
    """
    configuration = safe_load(
        read_remote_file(
            juju, substrate, unit, _config_path(substrate, container), container=container
        )
    )
    raw_providers = configuration.get("setParameter", {}).get("oidcIdentityProviders")
    if not raw_providers:
        return
    providers = json.loads(raw_providers)
    assert "serverCAFile" not in providers[0], f"{unit} still references the removed CA"


def get_oidc_access_token(
    juju: jubilant.Juju,
    juju_k8s_model: jubilant.Juju,
    substrate: Substrate,
    app_name: str,
    username: str = "oidc-test-user",
    ca_app_name: str | None = None,
) -> str:
    """Exchange the service account's existing app password for an OIDC access token."""
    password = get_authentik_app_password(juju_k8s_model, username)
    client_id = get_application_relation_data(juju, app_name, ENDPOINT_OAUTH, "client_id")
    token_endpoint = get_application_relation_data(juju, app_name, ENDPOINT_OAUTH, "token_endpoint")
    assert client_id, "OAuth relation is missing the client ID"
    assert token_endpoint, "OAuth relation is missing the token endpoint"

    ca = get_oauth_ca(
        juju, substrate, ca_app_name or app_name, container="mongos" if ca_app_name else "mongod"
    )

    with NamedTemporaryFile(mode="w", encoding="utf-8") as bundle:
        bundle.write(ca)
        bundle.flush()
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(
                token_endpoint,
                data={
                    "grant_type": "client_credentials",
                    "client_id": client_id,
                    "username": username,
                    "password": password,
                    "scope": "openid profile",
                },
                verify=bundle.name,
                timeout=30,
            )

    response.raise_for_status()
    access_token = response.json()["access_token"]
    assert access_token, "Authentik returned an empty access token"
    return access_token

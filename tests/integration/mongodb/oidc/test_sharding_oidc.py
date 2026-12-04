#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests for OIDC authentication on a sharded MongoDB cluster."""

from uuid import uuid4

import jubilant
import pytest
from pymongo.errors import OperationFailure

from single_kernel_mongo.config.statuses import OAuthStatuses
from tests.integration.helpers.constants import (
    CLUSTER_COMPONENTS,
    CONFIG_SERVER_APP_NAME,
    DATA_INTEGRATOR_APP_NAME,
    DEPLOYMENT_TIMEOUT,
    MONGOS_APP_NAME,
    NOBLE_BASE,
)
from tests.integration.helpers.jubilant_common import (
    deploy_charm,
)
from tests.integration.helpers.jubilant_oidc import (
    ENDPOINT_OAUTH,
    ENDPOINT_OAUTH_CERT,
    ENDPOINT_OAUTH_CERT_PROVIDER,
    OAUTH_CERT_OFFER,
    OAUTH_OFFER,
    assert_not_oidc_ca_reference_in_config,
    assert_not_oidc_identity_provider,
    configure_authentik_signing_key,
    consume_authentik_offers,
    create_authentik_user_and_group,
    create_mongodb_oidc_role,
    deploy_authentik,
    generate_mongodb_oidc_client,
    get_oidc_access_token,
    has_oidc_ca_file,
    teardown_authentik_offers,
)
from tests.integration.helpers.jubilant_sharding import (
    deploy_cluster_components,
    integrate_sharding_components,
)
from tests.integration.helpers.status_helpers import (
    are_agents_idle,
    are_apps_active_and_agents_idle,
    does_status_match,
    none_is_restarting,
)
from tests.integration.helpers.types import Substrate


def test_build_and_deploy(
    juju: jubilant.Juju,
    substrate: Substrate,
    mongodb_charm: str,
    mongod_resource: dict[str, str],
    mongos_charm: str,
    mongos_resource: dict[str, str],
) -> None:
    """Deploy the config server and two shards, then create the OIDC role through Mongos."""
    deploy_cluster_components(
        juju,
        substrate=substrate,
        mongodb_charm=mongodb_charm,
        mongod_resource=mongod_resource,
    )
    integrate_sharding_components(juju)

    deploy_charm(
        juju,
        mongos_charm,
        substrate,
        app_name=MONGOS_APP_NAME,
        mongod_resource=mongos_resource,
        num_units=1,
    )
    # data-integrator requests external_node_connectivity=True required so tests
    # can connect to mongos with a local pymongo client.
    juju.deploy(
        DATA_INTEGRATOR_APP_NAME,
        channel="latest/stable",
        base=NOBLE_BASE,
        config={"database-name": "test-database"},
    )
    juju.integrate(DATA_INTEGRATOR_APP_NAME, MONGOS_APP_NAME)
    juju.integrate(f"{MONGOS_APP_NAME}:cluster", f"{CONFIG_SERVER_APP_NAME}:cluster")

    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, DATA_INTEGRATOR_APP_NAME, idle_period=30
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    create_mongodb_oidc_role(juju, substrate, CONFIG_SERVER_APP_NAME, mongos=True)


def test_deploy_authentik(juju: jubilant.Juju, juju_k8s_model: jubilant.Juju) -> None:
    """Deploy Authentik and wait until its supporting applications are ready."""
    deploy_authentik(juju_k8s_model)
    consume_authentik_offers(juju, juju_k8s_model)
    user_id, password = create_authentik_user_and_group(juju_k8s_model)

    assert user_id > 0
    assert password


def test_integrate_oauth_only(
    juju: jubilant.Juju, substrate: Substrate, juju_k8s_model: jubilant.Juju
) -> None:
    """OIDC with a self-signed issuer is blocked until its CA is received."""
    config_server = CONFIG_SERVER_APP_NAME

    juju.integrate(f"{config_server}:{ENDPOINT_OAUTH}", f"{OAUTH_OFFER}:{ENDPOINT_OAUTH}")

    juju.wait(
        lambda status: are_agents_idle(status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30)
        and does_status_match(
            model_status=status,
            expected_unit_statuses={config_server: [OAuthStatuses.ISSUER_TLS_ERROR.value]},
            expected_app_statuses={},
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    # OIDC is never configured on config servers or shards.
    for unit in juju.status().get_units(config_server):
        assert_not_oidc_identity_provider(juju, substrate, unit)

    # TODO: remove when https://github.com/canonical/authentik-server-operator/issues/138 is fixed
    configure_authentik_signing_key(juju, juju_k8s_model, config_server)


def test_integrate_oauth_certificates(juju: jubilant.Juju, substrate: Substrate) -> None:
    """The config server distributes the issuer CA and enables OIDC on Mongos."""
    config_server = CONFIG_SERVER_APP_NAME
    juju.integrate(
        f"{config_server}:{ENDPOINT_OAUTH_CERT}",
        f"{OAUTH_CERT_OFFER}:{ENDPOINT_OAUTH_CERT_PROVIDER}",
    )

    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    for unit in juju.status().get_units(config_server):
        assert_not_oidc_identity_provider(juju, substrate, unit)
        assert not has_oidc_ca_file(juju, substrate, unit)


def test_oidc_user_can_write_and_read(
    juju: jubilant.Juju,
    substrate: Substrate,
    juju_k8s_model: jubilant.Juju,
) -> None:
    """Authenticate with the analytics user's token and access app.reports."""
    config_server = CONFIG_SERVER_APP_NAME
    token = get_oidc_access_token(
        juju, juju_k8s_model, substrate, config_server, ca_app_name=MONGOS_APP_NAME
    )
    document = {"_id": uuid4().hex, "number": 1}

    with generate_mongodb_oidc_client(
        juju, substrate, MONGOS_APP_NAME, token, mongos=True, external=True
    ) as client:
        authenticated = client.admin.command("connectionStatus")
        assert authenticated["authInfo"]["authenticatedUsers"]

        inserted = client.app.reports.insert_one(document)
        assert inserted.acknowledged

        report = client.app.reports.find_one({"_id": document["_id"]})
        assert report == document


def test_remove_oauth_blocks_and_prevents_writes(
    juju: jubilant.Juju, substrate: Substrate, juju_k8s_model: jubilant.Juju
) -> None:
    """Removing OAuth leaves a CA-only setup blocked and disables token authentication."""
    config_server = CONFIG_SERVER_APP_NAME
    token = get_oidc_access_token(
        juju, juju_k8s_model, substrate, config_server, ca_app_name=MONGOS_APP_NAME
    )
    juju.remove_relation(f"{config_server}:{ENDPOINT_OAUTH}", f"{OAUTH_OFFER}:{ENDPOINT_OAUTH}")

    juju.wait(
        lambda status: are_agents_idle(status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30)
        and does_status_match(
            model_status=status,
            expected_unit_statuses={},
            expected_app_statuses={config_server: [OAuthStatuses.MISSING_OAUTH_RELATION.value]},
        )
        and none_is_restarting(status, juju, config_server),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    for unit in juju.status().get_units(MONGOS_APP_NAME):
        assert_not_oidc_identity_provider(juju, substrate, unit, container="mongos")
        assert has_oidc_ca_file(
            juju, substrate, unit, container="mongos"
        ), f"{unit} is missing the OAuth CA file after removing OAuth"

    with generate_mongodb_oidc_client(
        juju, substrate, MONGOS_APP_NAME, token, mongos=True, external=True
    ) as client:
        with pytest.raises(OperationFailure):
            client.app.reports.insert_one({"_id": uuid4().hex, "number": 2})


def test_restore_oauth_then_remove_certificates_prevents_writes(
    juju: jubilant.Juju, substrate: Substrate, juju_k8s_model: jubilant.Juju
) -> None:
    """Restoring OAuth enables access; removing its self-signed CA blocks it again."""
    config_server = CONFIG_SERVER_APP_NAME
    juju.integrate(f"{config_server}:{ENDPOINT_OAUTH}", f"{OAUTH_OFFER}:{ENDPOINT_OAUTH}")
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    # TODO: remove when https://github.com/canonical/authentik-server-operator/issues/138 is fixed
    configure_authentik_signing_key(juju, juju_k8s_model, config_server)
    token = get_oidc_access_token(
        juju, juju_k8s_model, substrate, config_server, ca_app_name=MONGOS_APP_NAME
    )
    with generate_mongodb_oidc_client(
        juju, substrate, MONGOS_APP_NAME, token, mongos=True, external=True
    ) as client:
        assert client.app.reports.insert_one({"_id": uuid4().hex, "number": 3}).acknowledged

    juju.remove_relation(
        f"{config_server}:{ENDPOINT_OAUTH_CERT}",
        f"{OAUTH_CERT_OFFER}:{ENDPOINT_OAUTH_CERT_PROVIDER}",
    )
    juju.wait(
        lambda status: are_agents_idle(status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30)
        and does_status_match(
            model_status=status,
            expected_unit_statuses={
                config_server: [OAuthStatuses.ISSUER_TLS_ERROR.value],
                MONGOS_APP_NAME: [OAuthStatuses.ISSUER_TLS_ERROR.value],
            },
            expected_app_statuses={},
        )
        and none_is_restarting(status, juju, config_server),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )

    for unit in juju.status().get_units(MONGOS_APP_NAME):
        assert not has_oidc_ca_file(juju, substrate, unit, container="mongos")
        assert_not_oidc_ca_reference_in_config(juju, substrate, unit, container="mongos")

    with generate_mongodb_oidc_client(
        juju, substrate, MONGOS_APP_NAME, token, mongos=True, external=True
    ) as client:
        with pytest.raises(OperationFailure):
            client.app.reports.insert_one({"_id": uuid4().hex, "number": 4})


def test_teardown(juju: jubilant.Juju, juju_k8s_model: jubilant.Juju) -> None:
    """Remove the remaining OAuth relation and clean up cross-model offers."""
    config_server = CONFIG_SERVER_APP_NAME
    juju.remove_relation(f"{config_server}:{ENDPOINT_OAUTH}", f"{OAUTH_OFFER}:{ENDPOINT_OAUTH}")
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, *CLUSTER_COMPONENTS, MONGOS_APP_NAME, idle_period=30
        ),
        timeout=DEPLOYMENT_TIMEOUT,
        delay=5,
        successes=3,
    )
    teardown_authentik_offers(juju, juju_k8s_model)

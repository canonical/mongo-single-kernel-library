#!/usr/bin/env python3
# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

import json

import jubilant
import pytest

from single_kernel_mongo.config.statuses import MongosStatuses
from tests.integration.helpers.constants import (
    BASE,
    CHARMED_OPERATOR_USERNAME,
    CLUSTER_REL_NAME,
    CONFIG_SERVER_APP_NAME,
    CONFIG_SERVER_REL_NAME,
    DATA_INTEGRATOR_APP_NAME,
    DEPLOYMENT_TIMEOUT,
    MONGOS_APP_NAME,
    SHARD_ONE_APP_NAME,
    SHARD_REL_NAME,
    TEST_DB_NAME,
    TEST_GROUP_ROLE_NAME,
    TIMEOUT,
)
from tests.integration.helpers.jubilant_common import (
    deploy_charm,
    ensure_app_number_units,
    find_leader,
    get_connection_string,
    get_ip_from_unit,
    get_password,
    mongos_uri,
)
from tests.integration.helpers.jubilant_mongos import (
    generate_mongos_uri,
    get_k8s_public_ip,
    is_mongos_running,
)
from tests.integration.helpers.jubilant_relations import (
    create_mongodb_group_role,
    get_mongo_role_info,
    group_role_integrator_app_name,
)
from tests.integration.helpers.status_helpers import (
    are_agents_idle,
    are_apps_active_and_agents_idle,
    does_status_match,
)
from tests.integration.helpers.types import Substrate


def test_build_and_deploy(
    juju: jubilant.Juju,
    substrate: Substrate,
    mongodb_charm: str,
    mongos_charm: str,
    mongod_resource: dict[str, str],
    mongos_resource: dict[str, str],
) -> None:
    """Build and deploy a sharded cluster."""
    juju.deploy(DATA_INTEGRATOR_APP_NAME, channel="latest/stable", base=BASE)
    deploy_charm(
        juju,
        mongodb_charm,
        substrate,
        app_name=CONFIG_SERVER_APP_NAME,
        mongod_resource=mongod_resource,
        config={"role": "config-server"},
    )
    deploy_charm(
        juju,
        mongodb_charm,
        substrate,
        app_name=SHARD_ONE_APP_NAME,
        mongod_resource=mongod_resource,
        num_units=1,
        config={"role": "shard"},
    )
    deploy_charm(
        juju,
        mongos_charm,
        substrate,
        app_name=MONGOS_APP_NAME,
        mongod_resource=mongos_resource,
        num_units=1,
    )
    juju.wait(
        lambda status: are_agents_idle(
            status,
            DATA_INTEGRATOR_APP_NAME,
            SHARD_ONE_APP_NAME,
            CONFIG_SERVER_APP_NAME,
            idle_period=20,
        ),
        timeout=DEPLOYMENT_TIMEOUT,
    )

    if substrate == Substrate.k8s:
        juju.config(MONGOS_APP_NAME, {"expose-external": "nodeport"})
        juju.wait(
            lambda status: are_agents_idle(
                status,
                MONGOS_APP_NAME,
                idle_period=20,
            ),
            timeout=DEPLOYMENT_TIMEOUT,
        )


def test_mongos_starts_with_config_server(juju: jubilant.Juju, substrate: Substrate) -> None:
    """Verify mongos is running and can be accessed externally via IP-address."""
    # mongos cannot start until it has a host application
    juju.config(
        DATA_INTEGRATOR_APP_NAME,
        {
            "database-name": "test-database",
        },
    )

    juju.integrate(DATA_INTEGRATOR_APP_NAME, MONGOS_APP_NAME)

    juju.wait(
        lambda status: (
            are_agents_idle(
                status, MONGOS_APP_NAME, CONFIG_SERVER_APP_NAME, SHARD_ONE_APP_NAME, idle_period=20
            )
            and does_status_match(
                status, {MONGOS_APP_NAME: [MongosStatuses.MISSING_CONF_SERVER_REL.value]}
            )
        ),
        timeout=TIMEOUT,
    )
    # prepare sharded cluster
    juju.integrate(
        f"{SHARD_ONE_APP_NAME}:{SHARD_REL_NAME}",
        f"{CONFIG_SERVER_APP_NAME}:{CONFIG_SERVER_REL_NAME}",
    )
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, CONFIG_SERVER_APP_NAME, SHARD_ONE_APP_NAME, idle_period=20
        ),
        timeout=TIMEOUT,
    )

    # connect sharded cluster to mongos
    juju.integrate(
        f"{MONGOS_APP_NAME}:{CLUSTER_REL_NAME}",
        f"{CONFIG_SERVER_APP_NAME}:{CLUSTER_REL_NAME}",
    )
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, MONGOS_APP_NAME, CONFIG_SERVER_APP_NAME, SHARD_ONE_APP_NAME, idle_period=20
        ),
        timeout=TIMEOUT,
    )

    leader_name, _ = find_leader(juju, MONGOS_APP_NAME)
    uri = generate_mongos_uri(juju, substrate, MONGOS_APP_NAME, auth=False, external=True)
    mongos_running = is_mongos_running(
        juju,
        substrate,
        app_name=MONGOS_APP_NAME,
        unit_name=leader_name,
        uri=uri,
    )
    assert mongos_running, "Mongos is not currently running."


def test_mongos_has_user(juju: jubilant.Juju, substrate: Substrate) -> None:
    """Verify mongos has user and is able to connect externally via IP-address."""
    leader_name, _ = find_leader(juju, MONGOS_APP_NAME)
    uri = generate_mongos_uri(juju, substrate, DATA_INTEGRATOR_APP_NAME, auth=True, external=True)
    mongos_running = is_mongos_running(
        juju,
        substrate,
        app_name=MONGOS_APP_NAME,
        unit_name=leader_name,
        uri=uri,
    )
    assert mongos_running, "Mongos is not currently running."


def test_mongos_can_scale(juju: jubilant.Juju, substrate: Substrate) -> None:
    """Verify hosts are up to date after scaling."""
    # in order to scale mongos, we need to scale the host
    app_name = DATA_INTEGRATOR_APP_NAME if substrate == Substrate.lxd else MONGOS_APP_NAME
    n_units = len(juju.status().get_units(MONGOS_APP_NAME))
    ensure_app_number_units(juju, substrate, app_name=app_name, required_units=n_units + 1)

    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, MONGOS_APP_NAME, idle_period=20, unit_count=n_units + 1
        ),
        timeout=TIMEOUT,
    )
    rel_name = "mongos" if substrate == Substrate.lxd else "mongodb"
    uri_from_secret = get_connection_string(juju, DATA_INTEGRATOR_APP_NAME, rel_name)

    for mongos_unit_name, mongos_unit_status in juju.status().get_units(MONGOS_APP_NAME).items():
        if substrate == Substrate.lxd:
            mongos_ip = mongos_unit_status.public_address
        else:
            mongos_ip = get_k8s_public_ip()
        assert mongos_ip in uri_from_secret, f"host for {mongos_unit_name} is not present in URI"

        mongos_running = is_mongos_running(
            juju,
            substrate,
            app_name=DATA_INTEGRATOR_APP_NAME,
            unit_name=mongos_unit_name,
            uri=uri_from_secret,
        )
        assert mongos_running, f"Mongos is not currently running on unit {mongos_unit_name}."


@pytest.mark.skip_if_substrate(Substrate.k8s)
def test_ip_change_after_scale_down(juju: jubilant.Juju):
    """Destroy a unit and ensure that it's IP is removed from the URI."""
    _, first_mongos_host_status = next(iter(juju.status().get_units(MONGOS_APP_NAME).items()))

    unit_to_remove = next(iter(juju.status().get_units(DATA_INTEGRATOR_APP_NAME)))

    # destroy the first unit so the hosts are different from when the application was deployed
    first_mongos_host_public_address = first_mongos_host_status.public_address
    juju.remove_unit(unit_to_remove)

    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, MONGOS_APP_NAME, DATA_INTEGRATOR_APP_NAME, idle_period=20
        ),
        timeout=TIMEOUT,
    )

    uri_from_secret = get_connection_string(juju, DATA_INTEGRATOR_APP_NAME, "mongos")
    assert (
        first_mongos_host_public_address not in uri_from_secret
    ), "old host is still present in URI"


def _mongos_operator_uri(juju: jubilant.Juju, substrate: Substrate) -> str:
    """Builds an admin-capable URI against mongos, using the cluster's operator user.

    Used to run privileged commands that the regular data-integrator client
    isn't granted access to.
    """
    operator_password = get_password(
        juju, app_name=CONFIG_SERVER_APP_NAME, username=CHARMED_OPERATOR_USERNAME
    )
    _, mongos_unit_status = find_leader(juju, MONGOS_APP_NAME)
    mongos_host = get_ip_from_unit(substrate, mongos_unit_status)
    return mongos_uri(
        username=CHARMED_OPERATOR_USERNAME,
        password=operator_password,
        ip_addresses=[mongos_host],
    )


def test_group_entity_role_is_created(juju: jubilant.Juju, substrate: Substrate) -> None:
    """Check that a GROUP entity request via data-integrator creates the expected MongoDB role."""
    create_mongodb_group_role(juju, MONGOS_APP_NAME, TEST_GROUP_ROLE_NAME, db=TEST_DB_NAME)

    uri = _mongos_operator_uri(juju, substrate)
    role = get_mongo_role_info(
        juju, substrate, MONGOS_APP_NAME, uri, TEST_GROUP_ROLE_NAME, container_name="mongos"
    )

    assert role, f"Role {TEST_GROUP_ROLE_NAME} was not created."
    assert role.get("privileges", []) == [], "Unexpected privileges on the GROUP role."

    granted_roles = {(r["role"], r["db"]) for r in role.get("roles", [])}
    assert granted_roles == {
        ("readWrite", TEST_DB_NAME),
        ("enableSharding", TEST_DB_NAME),
    }, f"Unexpected roles granted to {TEST_GROUP_ROLE_NAME}: {role.get('roles')}"


def test_group_entity_role_permissions_changed_updates_role(
    juju: jubilant.Juju, substrate: Substrate
) -> None:
    """Check that changing entity-permissions on an established GROUP relation updates the role.

    This exercises the `database_entity_permissions_changed` event: data-integrator re-syncs
    `entity-permissions` into the relation data of the already-established GROUP relation, and
    the provider is expected to reconcile the role's privileges to match (via updateRole),
    without touching the roles granted by extra-group-roles.
    """
    integrator_app = group_role_integrator_app_name(TEST_GROUP_ROLE_NAME)
    collection = "testcollection"

    entity_permissions = json.dumps(
        [
            {
                "resource_name": f"{TEST_DB_NAME}.{collection}",
                "resource_type": "collection",
                "privileges": ["find", "insert"],
            }
        ]
    )
    juju.config(integrator_app, {"entity-permissions": entity_permissions})
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, integrator_app, MONGOS_APP_NAME, idle_period=20
        ),
        timeout=TIMEOUT,
    )

    uri = _mongos_operator_uri(juju, substrate)
    role = get_mongo_role_info(
        juju, substrate, MONGOS_APP_NAME, uri, TEST_GROUP_ROLE_NAME, container_name="mongos"
    )

    assert role, f"Role {TEST_GROUP_ROLE_NAME} does not exist."

    privileges = role.get("privileges", [])
    assert len(privileges) == 1, f"Unexpected privileges on {TEST_GROUP_ROLE_NAME}: {privileges}"
    resource = privileges[0].get("resource", {})
    assert resource.get("db") == TEST_DB_NAME, f"Unexpected privilege resource: {resource}"
    assert resource.get("collection") == collection, f"Unexpected privilege resource: {resource}"
    assert set(privileges[0].get("actions", [])) == {
        "find",
        "insert",
    }, f"Unexpected privilege actions: {privileges[0].get('actions')}"

    # extra-group-roles wasn't touched, so the granted roles should be unaffected.
    granted_roles = {(r["role"], r["db"]) for r in role.get("roles", [])}
    assert granted_roles == {
        ("readWrite", TEST_DB_NAME),
        ("enableSharding", TEST_DB_NAME),
    }, f"Unexpected roles granted to {TEST_GROUP_ROLE_NAME}: {role.get('roles')}"


def test_group_entity_role_is_removed_on_relation_removal(
    juju: jubilant.Juju, substrate: Substrate
) -> None:
    """Check that removing the GROUP entity relation drops the MongoDB role."""
    integrator_app = group_role_integrator_app_name(TEST_GROUP_ROLE_NAME)

    juju.remove_relation(integrator_app, MONGOS_APP_NAME)
    juju.wait(
        lambda status: are_apps_active_and_agents_idle(status, MONGOS_APP_NAME, idle_period=20),
        timeout=TIMEOUT,
    )

    uri = _mongos_operator_uri(juju, substrate)
    role = get_mongo_role_info(
        juju, substrate, MONGOS_APP_NAME, uri, TEST_GROUP_ROLE_NAME, container_name="mongos"
    )

    assert role is None, f"Role {TEST_GROUP_ROLE_NAME} still exists after relation removal."

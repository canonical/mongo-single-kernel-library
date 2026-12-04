# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

import logging
from typing import Any

import jubilant
from tenacity import (
    RetryError,
    Retrying,
    stop_after_delay,
    wait_fixed,
)

from tests.integration.helpers.constants import (
    BASE,
    DATA_INTEGRATOR_APP_NAME,
    TIMEOUT,
)
from tests.integration.helpers.jubilant_common import (
    add_juju_secret,
    execute_on_mongod,
    get_application_relation_data,
    get_mongodb_hostname_for_unit,
    get_mongodb_hostnames_for_app,
    replica_set_uri,
)
from tests.integration.helpers.status_helpers import (
    are_agents_idle,
    are_apps_active_and_agents_idle,
)
from tests.integration.helpers.types import Substrate

logger = logging.getLogger(__name__)


def verify_application_data(
    juju: jubilant.Juju, substrate: Substrate, app_name: str, database_app: str, relation_name: str
) -> bool:
    """Verifies the application relation metadata matches with the MongoDB deployment.

    Specifically, it verifies that all units are present in the URI and that there are no
    additional units
    """
    endpoints_str = None
    expected_addresses: dict[str, str] = {}
    try:
        for attempt in Retrying(stop=stop_after_delay(60), wait=wait_fixed(3)):
            with attempt:
                endpoints_str = get_application_relation_data(
                    juju, app_name, relation_name, "endpoints"
                )
                if not endpoints_str:
                    raise Exception("Missing endpoints URI")

                units = juju.status().get_units(database_app)
                expected_addresses = {
                    unit: get_mongodb_hostname_for_unit(juju, substrate, unit, unit_status)
                    for unit, unit_status in units.items()
                }
                for unit, public_address in expected_addresses.items():
                    if public_address not in endpoints_str:
                        raise Exception(f"unit {unit} not present in connection URI")

                if len(endpoints_str.split(",")) != len(units):
                    raise Exception(
                        "number of endpoints in replicaset URI do not match number of units"
                    )

    except RetryError:
        logger.error(
            "verify_application_data: gave up after retries. relation=%s "
            "actual_endpoints=%r expected_addresses=%s",
            relation_name,
            endpoints_str,
            expected_addresses,
        )
        return False

    return True


def assert_created_user_can_connect(
    juju: jubilant.Juju, substrate: Substrate, database_name: str, username: str, password: str
):
    """Verifies that the provided username can connect to the DB with the given password."""
    hosts = get_mongodb_hostnames_for_app(juju, substrate, database_name)
    uri = replica_set_uri(
        username=username, password=password, ip_addresses=list(hosts), replica_set=database_name
    )

    result = execute_on_mongod(
        juju,
        substrate,
        database_name,
        uri=uri,
        command="db.runCommand({ping: 1})",
        expecting_output=False,
    )

    assert result.succeeded, f"User {username} failed to connect with password {password}"


def group_role_integrator_app_name(role_name: str) -> str:
    """Returns the deterministic data-integrator app name used by create_mongodb_group_role."""
    return f"{role_name}-integrator"


def create_mongodb_group_role(
    juju: jubilant.Juju,
    app_name: str,
    role_name: str,
    db: str = "superdb",
) -> str:
    """Requests a MongoDB GROUP entity role via a dedicated data-integrator relation.

    This deploys its own data-integrator instance (configured with entity-type=GROUP and a
    requested-entities-secret keyed on role_name) and integrates it with app_name.

    Returns:
        The application name of the deployed data-integrator instance
    """
    integrator_app = group_role_integrator_app_name(role_name)

    juju.deploy(
        DATA_INTEGRATOR_APP_NAME,
        app=integrator_app,
        channel="latest/stable",
        base=BASE,
        config={"database-name": db, "entity-type": "GROUP"},
    )

    juju.wait(
        lambda status: are_agents_idle(status, integrator_app, idle_period=20),
        timeout=TIMEOUT,
    )

    secret_uri = add_juju_secret(
        juju, integrator_app, f"{role_name}-entity-secret", {role_name: "None"}
    )
    juju.config(integrator_app, {"requested-entities-secret": secret_uri})

    juju.integrate(integrator_app, app_name)

    juju.wait(
        lambda status: are_apps_active_and_agents_idle(
            status, integrator_app, app_name, idle_period=30
        ),
        timeout=TIMEOUT,
    )

    return integrator_app


def get_mongo_role_info(
    juju: jubilant.Juju,
    substrate: Substrate,
    app_name: str,
    uri: str,
    role_name: str,
    role_db: str = "admin",
    container_name: str = "mongod",
) -> dict[str, Any] | None:
    """Returns the role document for role_name on role_db (via rolesInfo), or None if absent."""
    result = execute_on_mongod(
        juju,
        substrate,
        app_name,
        uri=uri,
        command=(
            f"db.getSiblingDB('{role_db}').runCommand("
            f"{{rolesInfo: {{role: '{role_name}', db: '{role_db}'}}, showPrivileges: true}})"
        ),
        container_name=container_name,
    )
    assert result.succeeded, f"Failed to query rolesInfo for role {role_name}: {result.stderr}"

    roles = (result.data or {}).get("roles", [])
    return roles[0] if roles else None

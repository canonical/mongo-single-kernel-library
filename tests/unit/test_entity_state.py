# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Scenario-based tests for EntityState: pure GROUP/USER entity relation-data reads."""

import json
from dataclasses import replace

import pytest
from ops.testing import Relation, Secret

from single_kernel_mongo.exceptions import (
    InvalidEntityNameError,
    InvalidEntityPermissionsError,
    InvalidEntityRolesError,
)
from single_kernel_mongo.state.entity_state import EntityState
from tests.unit.auth_scenario_helpers import get_relation, mongo_state

DATABASE_ENDPOINT = "database"


def database_relation(remote_app_data: dict[str, str] | None = None) -> Relation:
    """Builds a `database` client relation with the given requirer-side fields."""
    return Relation(
        endpoint=DATABASE_ENDPOINT,
        remote_app_name="application",
        remote_app_data=remote_app_data or {},
    )


def entities_for(mongodb_ctx, state_in):
    """Enters the Scenario context and returns (EntityState, relation) for the `database` one."""
    relation = get_relation(state_in, DATABASE_ENDPOINT)
    with mongodb_ctx(mongodb_ctx.on.collect_unit_status(), state_in) as scenario:
        model = scenario.charm.model
        return EntityState(model), model.get_relation(DATABASE_ENDPOINT, relation.id)


def test_is_group_entity_requested_true(mongodb_ctx, mongodb_container):
    relation = database_relation({"entity-type": "GROUP"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.is_group_entity_requested(rel) is True
    assert entities.is_user_entity_requested(rel) is False


def test_is_user_entity_requested_true(mongodb_ctx, mongodb_container):
    relation = database_relation({"entity-type": "USER"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.is_user_entity_requested(rel) is True
    assert entities.is_group_entity_requested(rel) is False


def test_no_entity_type_requested(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.is_group_entity_requested(rel) is False
    assert entities.is_user_entity_requested(rel) is False


def test_get_group_entity_roles_defaults_to_default_role(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_roles(rel) == [
        {"role": "readWrite", "db": "mydb"},
        {"role": "enableSharding", "db": "mydb"},
    ]


def test_get_group_entity_roles_custom_category(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb", "extra-group-roles": "monitor"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_roles(rel) == [
        {"role": "explainRole", "db": "admin"},
        {"role": "clusterMonitor", "db": "admin"},
        {"role": "read", "db": "local"},
    ]


def test_get_group_entity_roles_invalid_category_raises(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb", "extra-group-roles": "not-a-real-role"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityRolesError):
        entities.get_group_entity_roles(rel)


def test_get_group_entity_privileges_unset_returns_empty(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_privileges(rel) == []


def test_get_group_entity_privileges_collection_resource(mongodb_ctx, mongodb_container):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [
                    {
                        "resource_name": "mydb.reports",
                        "resource_type": "collection",
                        "privileges": ["find", "insert"],
                    }
                ]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_privileges(rel) == [
        {"resource": {"db": "mydb", "collection": "reports"}, "actions": ["find", "insert"]}
    ]


def test_get_group_entity_privileges_database_resource_explicit_name(
    mongodb_ctx, mongodb_container
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [
                    {
                        "resource_name": "otherdb",
                        "resource_type": "database",
                        "privileges": ["dbStats"],
                    }
                ]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_privileges(rel) == [
        {"resource": {"db": "otherdb", "collection": ""}, "actions": ["dbStats"]}
    ]


def test_get_group_entity_privileges_database_resource_falls_back_to_relation_db(
    mongodb_ctx, mongodb_container
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [{"resource_name": "", "resource_type": "database", "privileges": ["dbStats"]}]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_privileges(rel) == [
        {"resource": {"db": "mydb", "collection": ""}, "actions": ["dbStats"]}
    ]


def test_get_group_entity_privileges_multiple_entries(mongodb_ctx, mongodb_container):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [
                    {
                        "resource_name": "mydb.reports",
                        "resource_type": "collection",
                        "privileges": ["find"],
                    },
                    {
                        "resource_name": "",
                        "resource_type": "database",
                        "privileges": ["dbStats"],
                    },
                ]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_group_entity_privileges(rel) == [
        {"resource": {"db": "mydb", "collection": "reports"}, "actions": ["find"]},
        {"resource": {"db": "mydb", "collection": ""}, "actions": ["dbStats"]},
    ]


def test_get_group_entity_privileges_invalid_json_raises(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb", "entity-permissions": "{not json"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


def test_get_group_entity_privileges_not_a_list_raises(mongodb_ctx, mongodb_container):
    relation = database_relation(
        {"database": "mydb", "entity-permissions": json.dumps({"not": "a list"})}
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


@pytest.mark.parametrize(
    "permission",
    [
        {"resource_type": "collection", "privileges": ["find"]},  # missing resource_name
        {"resource_name": "mydb.reports", "privileges": ["find"]},  # missing resource_type
        {"resource_name": "mydb.reports", "resource_type": "collection"},  # missing privileges
    ],
)
def test_get_group_entity_privileges_missing_keys_raises(
    mongodb_ctx, mongodb_container, permission
):
    relation = database_relation(
        {"database": "mydb", "entity-permissions": json.dumps([permission])}
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


def test_get_group_entity_privileges_collection_resource_name_not_string_raises(
    mongodb_ctx, mongodb_container
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [{"resource_name": 123, "resource_type": "collection", "privileges": ["find"]}]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


def test_get_group_entity_privileges_collection_resource_name_missing_collection_raises(
    mongodb_ctx, mongodb_container
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [
                    {
                        "resource_name": "mydb",
                        "resource_type": "collection",
                        "privileges": ["find"],
                    }
                ]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


def test_get_group_entity_privileges_unsupported_resource_type_raises(
    mongodb_ctx, mongodb_container
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [{"resource_name": "mydb", "resource_type": "cluster", "privileges": ["find"]}]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


@pytest.mark.parametrize(
    "actions",
    [
        [],
        "find",
        ["find", ""],
        ["find", 123],
    ],
)
def test_get_group_entity_privileges_invalid_actions_raises(
    mongodb_ctx, mongodb_container, actions
):
    relation = database_relation(
        {
            "database": "mydb",
            "entity-permissions": json.dumps(
                [
                    {
                        "resource_name": "mydb.reports",
                        "resource_type": "collection",
                        "privileges": actions,
                    }
                ]
            ),
        }
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityPermissionsError):
        entities.get_group_entity_privileges(rel)


def test_get_requested_entity_name_unset_returns_none(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_requested_entity_name(rel) is None


def test_get_requested_entity_name_not_a_secret_uri_returns_none(mongodb_ctx, mongodb_container):
    relation = database_relation({"database": "mydb", "requested-entity-secret": "not-a-secret"})
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_requested_entity_name(rel) is None


def test_get_requested_entity_name_secret_not_found_returns_none(mongodb_ctx, mongodb_container):
    relation = database_relation(
        {"database": "mydb", "requested-entity-secret": "secret:doesnotexist"}
    )
    state_in = mongo_state(mongodb_container, relations={relation})

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_requested_entity_name(rel) is None


def test_get_requested_entity_name_missing_entity_name_key_raises(mongodb_ctx, mongodb_container):
    secret = Secret(tracked_content={"something-else": "value"})
    relation = database_relation(
        {"database": "mydb", "requested-entity-secret": secret.id},
    )
    state_in = replace(
        mongo_state(mongodb_container, relations={relation}),
        secrets={secret},
    )

    entities, rel = entities_for(mongodb_ctx, state_in)

    with pytest.raises(InvalidEntityNameError):
        entities.get_requested_entity_name(rel)


def test_get_requested_entity_name_happy_path(mongodb_ctx, mongodb_container):
    secret = Secret(tracked_content={"entity-name": "supergroup"})
    relation = database_relation(
        {"database": "mydb", "requested-entity-secret": secret.id},
    )
    state_in = replace(
        mongo_state(mongodb_container, relations={relation}),
        secrets={secret},
    )

    entities, rel = entities_for(mongodb_ctx, state_in)

    assert entities.get_requested_entity_name(rel) == "supergroup"

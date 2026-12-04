#!/usr/bin/env python3
# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Pure, relation-parameterized reads/computations for GROUP/USER entity requests.

Unlike `managers/mongo.py`, nothing here talks to MongoDB: these methods only read
relation data (and resolve the one Juju secret `requested-entity-secret` points to) to
answer "what, exactly, is this relation asking for".

Exposed on `CharmState` as the `entities` property (see `charm_state.py`), so callers use
`self.state.entities.is_group_entity_requested(relation)` - the same namespaced-sub-state
shape as `self.state.tls`/`self.state.cluster`/`self.state.app_peer_data`. Unlike those,
`EntityState` isn't bound to one specific, well-known relation at property-access time: any
client or cluster relation might carry entity-type/entity-permissions/extra-group-roles
fields, so every method still takes `relation` as a parameter.

Like `TLSState`/`ClusterState`, `EntityState` is constructed with only the narrow, specific
dependency it actually needs (`model`) rather than a back-reference to the whole `CharmState`.
"""

from __future__ import annotations

import json
import logging

from dacite import from_dict
from ops import Model
from ops.model import ModelError, Relation, SecretNotFoundError

from single_kernel_mongo.exceptions import (
    InvalidEntityNameError,
    InvalidEntityPermissionsError,
    InvalidEntityRolesError,
)
from single_kernel_mongo.lib.charms.data_platform_libs.v0.data_interfaces import (
    ENTITY_GROUP,
    ENTITY_USER,
    DatabaseProviderData,
)
from single_kernel_mongo.utils.mongo_config import MongoConfiguration
from single_kernel_mongo.utils.mongodb_users import REGULAR_ROLES, DBPrivilege

logger = logging.getLogger(__name__)


class EntityState:
    """GROUP/USER entity request lookups for an arbitrary client/cluster relation."""

    def __init__(self, model: Model):
        self.model = model

    def is_group_entity_requested(self, relation: Relation) -> bool:
        """Returns True if a GROUP entity (role) was requested on this relation."""
        data_interface = DatabaseProviderData(self.model, relation.name)
        return data_interface.fetch_relation_field(relation.id, "entity-type") == ENTITY_GROUP

    def is_user_entity_requested(self, relation: Relation) -> bool:
        """Returns True if a USER entity was requested on this relation.

        USER entity is not supported at the moment.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        return data_interface.fetch_relation_field(relation.id, "entity-type") == ENTITY_USER

    def get_group_entity_roles(self, relation: Relation) -> list[DBPrivilege]:
        """Computes the roles a GROUP entity's role should inherit from `extra-group-roles`.

        Resolves `extra-group-roles` into valid MongoDB roles for a relation GROUP entity.
        Only default or known charmed roles are allowed.

        Raises:
            InvalidEntityRolesError: if invalid roles are requested.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        database_name = data_interface.fetch_relation_field(relation.id, "database")
        extra_group_roles = (
            data_interface.fetch_relation_field(relation.id, "extra-group-roles") or "default"
        )
        config = from_dict(
            data_class=MongoConfiguration,
            data={
                "database": database_name,
                "username": "",
                "password": "",
                "hosts": set(),
                "roles": set(extra_group_roles.split(",")),
                "tls_enabled": False,
            },
        )
        try:
            return config.supported_roles
        except KeyError as e:
            valid_roles = ["default", *(role.value for role in REGULAR_ROLES)]
            raise InvalidEntityRolesError(
                f"Unsupported extra-group-roles value {e.args[0]!r} for {relation}. "
                f"Expected 'default' or one of: {valid_roles}."
            ) from e

    def get_group_entity_privileges(self, relation: Relation) -> list[dict]:  # noqa: C901
        """Computes the privileges request of a GROUP entity.

        `entity-permissions` contains the `resource_name`, `resource_type`, and `privileges` keys.
        - `resource_type: "collection" or "database"`.
          - For `"collection"`, `resource_name` must be `"<db>.<collection>"` - it isn't
            restricted to this relation's own requested `database`, so a GROUP's privileges
            can reference any database/collection, not just the one it requested.
          - For `"database"`, `resource_name` is just a database name (or empty, to fall
            back to this relation's own requested `database`), scoping every collection in it.
        - `privileges`: a list of strings.

        Example - given this relation's `database` field is `"app"`, and its
        `entity-permissions` field holds:

            [
                {
                    "resource_name": "app.reports",
                    "resource_type": "collection",
                    "privileges": ["find", "insert"]
                },
                {
                    "resource_name": "",
                    "resource_type": "database",
                    "privileges": ["dbStats"]
                }
            ]

        this returns:

            [
                {
                    "resource": {"db": "app", "collection": "reports"},
                    "actions": ["find", "insert"]
                },
                {
                    "resource": {"db": "app", "collection": ""},
                    "actions": ["dbStats"]
                }
            ]

        If `entity-permissions` isn't set at all, returns `[]`

        Raises:
            InvalidEntityPermissionsError: if `entity-permissions` is invalid.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        raw_permissions = data_interface.fetch_relation_field(relation.id, "entity-permissions")
        if not raw_permissions:
            return []

        database_name = data_interface.fetch_relation_field(relation.id, "database")

        try:
            permissions = json.loads(raw_permissions)
        except json.JSONDecodeError as e:
            raise InvalidEntityPermissionsError(
                f"entity-permissions for {relation} is not valid JSON: {e}"
            ) from e

        if not isinstance(permissions, list):
            raise InvalidEntityPermissionsError(
                f"entity-permissions for {relation} must be a JSON array."
            )

        privileges: list[dict] = []
        for permission in permissions:
            try:
                resource_name = permission["resource_name"]
                resource_type = permission["resource_type"]
                actions = permission["privileges"]
            except (KeyError, TypeError) as e:
                raise InvalidEntityPermissionsError(
                    f"Invalid entity-permissions entry for {relation}: {permission!r}. "
                    "Expected keys: resource_name, resource_type, privileges."
                ) from e

            if resource_type == "collection":
                if not isinstance(resource_name, str):
                    raise InvalidEntityPermissionsError(
                        f"Invalid collection resource_name {resource_name!r} for {relation}. "
                        "Expected a '<db>.<collection>' string."
                    )
                db, _, collection = resource_name.partition(".")
                if not db or not collection:
                    raise InvalidEntityPermissionsError(
                        f"Invalid collection resource_name {resource_name!r} for {relation}. "
                        "Expected '<db>.<collection>'."
                    )
                resource = {"db": db, "collection": collection}
            elif resource_type == "database":
                resource = {"db": resource_name or database_name, "collection": ""}
            else:
                raise InvalidEntityPermissionsError(
                    f"Unsupported resource_type '{resource_type}' for {relation}. "
                    "Expected 'collection' or 'database'."
                )

            if (
                not actions
                or not isinstance(actions, list)
                or not all(isinstance(action, str) and action for action in actions)
            ):
                raise InvalidEntityPermissionsError(
                    f"Invalid privileges list for resource '{resource_name}' on {relation}: "
                    f"{actions!r}. Expected a non-empty list of non-empty action strings."
                )

            privileges.append({"resource": resource, "actions": actions})

        return privileges

    def get_requested_entity_name(self, relation: Relation) -> str | None:
        """Resolves the name of the GROUP entity requested on this relation.

        The entity name is stored in the `requested-entity-secret` relation field.

        Raises:
            InvalidEntityNameError: if the secret *was* resolved, but its content doesn't
                have a usable `entity-name` - this is a validation failure, not something
                that will resolve by waiting/retrying.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        secret_uri = data_interface.fetch_relation_field(relation.id, "requested-entity-secret")
        if not secret_uri:
            return None

        if not secret_uri.startswith("secret:"):
            logger.warning("Invalid requested-entity-secret for %s: %r", relation, secret_uri)
            return None

        try:
            content = self.model.get_secret(id=secret_uri).get_content(refresh=True)
        except (ModelError, SecretNotFoundError) as e:
            logger.warning("Unable to access requested-entity-secret for %s: %r", relation, e)
            return None

        if not (entity_name := content.get("entity-name")):
            raise InvalidEntityNameError(
                f"requested-entity-secret for {relation} has no usable entity-name: {content!r}"
            )

        return entity_name

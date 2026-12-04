#!/usr/bin/env python3
# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""Manager for handling database events."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ops import RelationBrokenEvent
from ops.charm import RelationChangedEvent, RelationEvent
from ops.framework import Object
from pymongo.errors import PyMongoError

from single_kernel_mongo.config.literals import Substrates
from single_kernel_mongo.config.relations import RelationNames
from single_kernel_mongo.config.statuses import EntityStatuses
from single_kernel_mongo.core.structured_config import MongoDBRoles
from single_kernel_mongo.exceptions import (
    DatabaseRequestedHasNotRunYetError,
    EntityError,
    FailedToGetHostsError,
    UpgradeInProgressError,
)
from single_kernel_mongo.lib.charms.data_platform_libs.v0.data_interfaces import DatabaseProvides
from single_kernel_mongo.utils.event_helpers import defer_event_with_info_log

if TYPE_CHECKING:
    from single_kernel_mongo.core.operator import OperatorProtocol

logger = logging.getLogger()


class DatabaseEventsHandler(Object):
    """Manager for handling database events."""

    def __init__(self, dependent: OperatorProtocol, relation_name: RelationNames):
        super().__init__(parent=dependent, key=relation_name.value)
        self.dependent = dependent
        self.manager = dependent.mongo_manager
        self.charm = dependent.charm
        self.relation_name = relation_name
        self.database_provides = DatabaseProvides(
            self.charm, relation_name=self.relation_name.value
        )

        self.framework.observe(
            self.charm.on[relation_name.value].relation_departed,
            self.dependent.check_relation_broken_or_scale_down,
        )
        self.framework.observe(
            self.charm.on[relation_name.value].relation_broken, self._on_relation_event
        )
        self.framework.observe(
            self.charm.on[relation_name.value].relation_changed, self._on_relation_event
        )
        self.framework.observe(
            self.database_provides.on.database_requested, self._on_relation_event
        )
        self.framework.observe(
            self.database_provides.on.database_entity_requested, self._on_relation_event
        )
        self.framework.observe(
            self.database_provides.on.database_entity_permissions_changed,
            self._on_relation_event,
        )

    def _on_relation_event(self, event: RelationEvent) -> None:
        """Handle relation joined, changed, or broken events.

        When relations join, change, or depart, the :class:`MongoDBClientRelation`
        creates or drops MongoDB users and roles, and sets credentials into relation
        data. As a result, related charm gets credentials for accessing the
        MongoDB database.
        """
        if (
            self.dependent.substrate == Substrates.VM
            and self.relation_name == RelationNames.MONGOS_PROXY
        ):
            self.dependent.update_proxy_connection(event.relation)  # type: ignore[attr-defined]
            return

        try:
            if not self.pass_hook_checks(event):
                logger.info(f"Skipping {type(event)}: Hook checks did not pass")
                return
        except UpgradeInProgressError:
            logger.warning(
                "Adding relations is not supported during an upgrade. The charm may be in a broken, unrecoverable state."
            )
            logger.info(f"Skipping {type(event)}: Hook checks did not pass")
            event.defer()
            return

        try:
            match event:
                case RelationBrokenEvent():
                    self._handle_relation_broken(event)
                case RelationChangedEvent():
                    self._handle_relation_changed(event)
                case _:
                    self.manager.reconcile_client_access(event.relation)
        except (PyMongoError, FailedToGetHostsError, DatabaseRequestedHasNotRunYetError) as e:
            # Failed to get hosts error is unique to mongos-k8s charm. In other charms we do not
            # foresee issues to retrieve hosts. However in external mongos-k8s, the leader can
            # attempt to retrieve hosts while non-leader units are still enabling node port
            # resulting in an exception.
            logger.error("Deferring _on_relation_event since: error=%r", e)
            event.defer()
            return
        except EntityError as e:
            logger.error("Entity error for relation %s: %s", event.relation.id, e)
            self.dependent.state.statuses.add(
                EntityStatuses.status_for_entity_error(e),
                scope="unit",
                component=self.dependent.name,
            )
            return

    def _handle_relation_broken(self, event: RelationBrokenEvent) -> None:
        """Removes the user or role for this relation, unless it isn't actually going away."""
        if not self.dependent.state.has_departed_run(event.relation.id):
            defer_event_with_info_log(
                logger,
                event,
                "relation broken",
                "must wait for relation departed hook to decide if relation should be removed.",
            )
            return
        if self.dependent.state.is_scaling_down(event.relation.id):
            logger.info("Relation broken event due to scale down, do not proceed to remove users.")
            return
        logger.info("Relation broken event due to relation removal, proceed to remove user.")
        self.manager.remove_client_access(event.relation)

    def _handle_relation_changed(self, event: RelationChangedEvent) -> None:
        """Handles a plain relation-changed event not covered by a more specific event.

        This is the fallback for any relation-data change that didn't match one of the
        library's more specific `database_requested`/`database_entity_requested`/
        `database_entity_permissions_changed` events - usually just a diff we don't act on.
        It's also the only place `entity-type` being added *after* a relation already got a
        plain user would ever surface: the library doesn't emit any custom event for that
        transition at all.
        """
        logger.info("Relation changed event, updating relation data.")
        username = f"relation-{event.relation.id}"
        if username in self.dependent.state.app_peer_data.managed_users and (
            self.dependent.state.entities.is_group_entity_requested(event.relation)
            or self.dependent.state.entities.is_user_entity_requested(event.relation)
        ):
            # entity-type can't be added retroactively: the library only emits
            # database_entity_requested when `database`/`entity-type` are added
            # *together*; adding entity-type to an already-established plain-user relation
            # fires no custom event at all, so without this check we'd silently keep the
            # old plain user forever and never create a role.
            logger.error(
                "entity-type was added to relation %s after it was already established "
                "as a plain user; this isn't supported.",
                event.relation.id,
            )
            self.dependent.state.statuses.add(
                EntityStatuses.ENTITY_TYPE_ADDED_LATE.value,
                scope="unit",
                component=self.dependent.name,
            )
            return
        self.manager.update_diff(event.relation)

    # Checks:
    def pass_hook_checks(self, event: RelationEvent) -> bool:
        """Runs the pre-hooks checks for MongoDBProvider, returns True if all pass."""
        # First, ensure that the relation is valid, useless to do anything else otherwise
        if not self.dependent.state.is_role(MongoDBRoles.MONGOS) and (
            status := self.dependent.get_relation_feasible_status(self.relation_name)
        ):
            self.dependent.state.statuses.add(status, scope="unit", component=self.dependent.name)
            return False

        # We only support GROUP entity or no entity.
        if self.dependent.state.entities.is_user_entity_requested(event.relation):
            self.dependent.state.statuses.add(
                EntityStatuses.UNSUPPORTED_ENTITY_TYPE.value,
                scope="unit",
                component=self.dependent.name,
            )
            return False

        # We shouldn't try to create or update users if the database is not
        # initialised. We will create users as part of initialisation.
        if not self.dependent.state.db_initialised:
            return False

        if not self.charm.unit.is_leader():
            return False

        if self.dependent.refresh_in_progress:
            logger.warning(
                "Adding relations is not supported during an upgrade. The charm may be in a broken, unrecoverable state."
            )
            raise UpgradeInProgressError

        return True

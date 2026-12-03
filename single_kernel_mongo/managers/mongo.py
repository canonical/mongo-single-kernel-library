#!/usr/bin/env python3
# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""The Mongo manager.

In this class, we manage the mongo database internals.

This class is in charge of creating users, databases, initialising replicat sets, etc.
"""

from __future__ import annotations

import json
import logging
from typing import TYPE_CHECKING, final
from urllib.parse import urlencode

from dacite import from_dict
from data_platform_helpers.advanced_statuses.models import StatusObject
from data_platform_helpers.advanced_statuses.protocol import (
    AbstractManagerStatus,
)
from data_platform_helpers.advanced_statuses.types import Scope
from ops import Object
from ops.model import ModelError, Relation, SecretNotFoundError
from pymongo.errors import (
    AutoReconnect,
    OperationFailure,
    PyMongoError,
    ServerSelectionTimeoutError,
)
from tenacity import Retrying, stop_after_attempt, wait_fixed

from single_kernel_mongo.config.literals import MongoPorts, Substrates
from single_kernel_mongo.config.statuses import CharmStatuses, MongodStatuses
from single_kernel_mongo.core.structured_config import MongoConfigModel, MongoDBRoles
from single_kernel_mongo.exceptions import (
    DatabaseRequestedHasNotRunYetError,
    DeployedWithoutTrustError,
    FailedToElectNewPrimaryError,
    InvalidEntityPermissionsError,
    MissingCredentialsError,
    RoleNameConflictError,
    SetPasswordError,
)
from single_kernel_mongo.lib.charms.data_platform_libs.v0.data_interfaces import (
    ENTITY_GROUP,
    ENTITY_USER,
    DatabaseProviderData,
)
from single_kernel_mongo.managers.k8s import K8sManager
from single_kernel_mongo.state.charm_state import CharmState
from single_kernel_mongo.state.tls_state import SECRET_CA_LABEL
from single_kernel_mongo.utils.mongo_config import (
    EMPTY_CONFIGURATION,
    MongoConfiguration,
)
from single_kernel_mongo.utils.mongo_connection import MongoConnection, NotReadyError
from single_kernel_mongo.utils.mongodb_users import (
    OPERATOR_ROLE,
    RESERVED_ROLE_NAMES,
    AuthRestrictions,
    CharmedBackupUser,
    CharmedLogRotateUser,
    CharmedOperatorUser,
    CharmedStatsUser,
    DBPrivilege,
    MongoDBUser,
)
from single_kernel_mongo.utils.network_helpers import (
    cidrs,
    get_cidr_for_ip_list,
    network_for_relation,
)

if TYPE_CHECKING:
    from single_kernel_mongo.abstract_charm import AbstractMongoCharm
    from single_kernel_mongo.core.operator import MainWorkloadType, OperatorProtocol

logger = logging.getLogger(__name__)


@final
class MongoManager(Object, AbstractManagerStatus[CharmState]):
    """Manager for Mongo related operations."""

    def __init__(
        self,
        dependent: OperatorProtocol,
        workload: MainWorkloadType,
        state: CharmState,
        substrate: Substrates,
    ) -> None:
        super().__init__(parent=dependent, key="managers")
        self.name: str = "mongo"
        self.charm: AbstractMongoCharm[MongoConfigModel, OperatorProtocol] = dependent.charm
        self.workload: MainWorkloadType = workload
        self.state: CharmState = state
        self.substrate: Substrates = substrate

        pod_name = self.model.unit.name.replace("/", "-")
        self.k8s = K8sManager(pod_name, self.model.name)
        if self.substrate == Substrates.K8S:
            try:
                self.k8s.get_pod()
            except DeployedWithoutTrustError:
                self.state.statuses.add(
                    CharmStatuses.DEPLOYED_WITHOUT_TRUST.value,
                    scope="unit",
                    component=self.charm.name,
                )

    def mongod_ready(self, uri: str | None = None, direct: bool = True) -> bool:
        """Is MongoDB ready and running?

        Pass direct=True, when checking if a *single replica* is ready.
        Pass direct=False, when checking if the entire replica set is ready
        """
        port = (
            MongoPorts.MONGOS_PORT.value
            if self.state.is_role(MongoDBRoles.MONGOS)
            else MongoPorts.MONGODB_PORT.value
        )
        params = self.state.operator_config.tls_config

        actual_uri = uri or f"mongodb://localhost:{port}"
        actual_uri = f"{actual_uri}/?{urlencode(params)}"

        try:
            with MongoConnection(EMPTY_CONFIGURATION, actual_uri, direct=direct) as direct_mongo:
                return direct_mongo.is_ready
        except FileNotFoundError as e:
            # Handle the missing external-cert.pem file because the unit is waiting a restart.
            logger.warning("Failed to connect to mongod: %s", e)
            return False

    def set_user_password(self, user: MongoDBUser, password: str) -> None:
        """Sets the password for a given username in the workload and secrets.

        Raises:
            SetPasswordError
        """
        with MongoConnection(self.state.mongo_config) as mongo:
            try:
                mongo.set_user_password(user.username, password)
            except NotReadyError:
                raise SetPasswordError(
                    "Failed changing the password: Not all members healthy or finished initial sync."
                )
            except PyMongoError as e:
                raise SetPasswordError(f"Failed changing the password: {e}")

        self.state.set_user_password(user, password)

    def initialise_replica_set(self) -> None:
        """Initialises the replica set."""
        # We build a config with a single host, the others will be added afterwards.
        with MongoConnection(self.state.mongo_config, "localhost", direct=True) as direct_mongo:
            direct_mongo.init_replset(host=self.state.unit_peer_data.internal_address)

    def initialise_charm_admin_users(self) -> None:
        """First initialisation of each user."""
        self._initialise_charmed_operator_user()
        self._initialise_user(CharmedStatsUser)
        self._initialise_user(CharmedBackupUser)
        self._initialise_user(CharmedLogRotateUser)

    def _initialise_charmed_operator_user(self):
        """Creates initial admin user for MongoDB.

        Initial admin user can be created only through localhost connection.
        see https://www.mongodb.com/docs/manual/core/localhost-exception/
        unfortunately, pymongo unable to create connection that considered
        as local connection by MongoDB, even if socket connection used.
        As a result, where are only hackish ways to create initial user.
        It is needed to install mongodb-clients inside charm container to make
        this function work correctly.
        """
        if self.state.app_peer_data.is_user_created(CharmedOperatorUser.username):
            return
        config = self.state.mongo_config
        cmd = [
            "--quiet",
            "--eval",
            '"db.createUser({'
            f"  user: '{config.username}',"
            "  pwd: passwordPrompt(),"
            f"  roles: {OPERATOR_ROLE},"
            "  mechanisms: ['SCRAM-SHA-256'],"
            "  passwordDigestor: 'server',"
            '})"',
        ]
        self.workload.run_bin_command("mongodb://localhost/admin", cmd, input=config.password)
        self.state.app_peer_data.set_user_created(CharmedOperatorUser.username)

    def _initialise_user(self, user: MongoDBUser):
        """Creates a user and sets its role on the MongoDB database."""
        if self.state.app_peer_data.is_user_created(user.username):
            return
        with MongoConnection(self.state.mongo_config) as mongo:
            logger.info(f"Creating the {user.username} user roles…")
            mongo.create_role(
                role_name=user.mongodb_role,
                privileges=[user.privileges] if user.privileges else None,
            )
            logger.info(f"Creating the {user.username} user...")
            config = self.state.mongodb_config_for_user(
                user, auth_restrictions=self.state.local_auth_restrictions
            )
            mongo.create_user(
                config.username,
                config.password,
                config.supported_roles,
                auth_restrictions=config.auth_restrictions,
            )

        self.state.app_peer_data.set_user_created(user.username)

    def update_users_local_auth_restrictions(
        self, auth_restrictions: list[AuthRestrictions]
    ) -> None:
        """Update auth restrictions for internal users that connect locally.

        Args:
            auth_restrictions: The auth restrictions to apply.
        """
        for user in (CharmedStatsUser, CharmedBackupUser, CharmedLogRotateUser):
            if not self.state.app_peer_data.is_user_created(user.username):
                continue
            with MongoConnection(self.state.mongo_config) as mongo:
                config = self.state.mongodb_config_for_user(
                    user, auth_restrictions=auth_restrictions
                )
                mongo.update_user_auth_restrictions(config)

    def update_cluster_ip_source_allowlist(self, allowlist: list[str]) -> None:
        """Update the cluster IP source allowlist at runtime."""
        config = self.state.mongodb_config_for_user(
            CharmedOperatorUser, hosts={"localhost"}, standalone=True
        )
        with MongoConnection(config, direct=True) as mongo:
            mongo.set_cluster_ip_source_allowlist(allowlist)

    def reconcile_mongo_users_and_dbs(
        self,
        relation: Relation,
        relation_departing: bool = False,
        relation_changed: bool = False,
    ):
        """Oversees the users of the relation.

        Function manages user by removing, updated, and creating
        users; and dropping databases when necessary.

        Args:
            relation: The relation are working with.
            departing: If this is a relation broken event.
            event: relation event or None.

        Raises:
            PyMongoError
        """
        match (relation_departing, relation_changed):
            case (False, False):
                if self.is_group_entity_requested(relation):
                    if str(relation.id) in self.state.app_peer_data.managed_roles:
                        # The role already exists: this is `database_entity_permissions_
                        # changed` (not the initial request), re-apply its new privileges.
                        self.update_role(relation)
                    else:
                        self.add_role(
                            relation,
                            self.get_group_entity_roles(relation),
                            self.get_group_entity_privileges(relation),
                        )
                else:
                    self.add_user(relation)
                    self.update_user(relation)
            case (True, False):
                self.remove_user(relation)
                self.remove_role(relation)
            case (False, True):
                self.update_diff(relation)
            case (True, True):
                raise ValueError("This case should never happen")

    def update_diff(self, relation: Relation):
        """Update the relation databag with the diff of data.

        Args:
            relation: The relation to update the databag from.
        """
        if not self.charm.unit.is_leader():
            return
        data_interface = DatabaseProviderData(
            self.model,
            relation.name,
        )
        # We do nothing if the Database Requested event has not run yet.
        if not data_interface.fetch_relation_field(relation.id, "database"):
            logger.info(f"Database Requested for {relation} has not run yet, skipping.")
            raise DatabaseRequestedHasNotRunYetError

        if not relation.units:
            logger.info(f"Database Requested for {relation} has not run yet, skipping.")
            raise DatabaseRequestedHasNotRunYetError

        actual_data = data_interface.fetch_relation_data([relation.id]).get(relation.id, {})
        new_data = {key: value for key, value in actual_data.items() if key != "data"}
        data_interface.update_relation_data(relation.id, {"data": json.dumps(new_data)})

    def add_user(self, relation: Relation):
        """Add a user for this relation."""
        managed_users = self.state.app_peer_data.managed_users
        data_interface = DatabaseProviderData(
            self.model,
            relation.name,
        )
        username = f"relation-{relation.id}"

        # We do nothing if the Database Requested event has not run yet.
        if not data_interface.fetch_relation_field(relation.id, "database"):
            logger.info(f"Database Requested for {relation} has not run yet, skipping.")
            raise DatabaseRequestedHasNotRunYetError

        if not relation.units:
            logger.info(f"Database Requested for {relation} has not run yet, skipping.")
            raise DatabaseRequestedHasNotRunYetError

        with MongoConnection(self.state.mongo_config) as mongo:
            has_user = mongo.user_exists(username)

        # We do nothing if the user already exists in DB.
        if has_user:
            return

        auth_restrictions = self._compute_auth_restrictions(relation, data_interface)

        with MongoConnection(self.state.mongo_config) as mongo:
            config = self.get_config(
                username,
                None,  # We are creating the user, which means we don't have password for it yet
                data_interface,
                relation,
            )
            logger.info("Create relation user: %s on %s", config.username, config.database)

            mongo.create_user(
                config.username,
                config.password,
                config.supported_roles,
                auth_restrictions=auth_restrictions,
            )
            managed_users.add(username)
            data_interface.set_database(relation.id, config.database)
            data_interface.set_credentials(relation.id, config.username, config.password)

            self.state.app_peer_data.managed_users = managed_users

            if self.state.is_role(MongoDBRoles.CONFIG_SERVER):
                return

            data_interface.set_endpoints(relation.id, ",".join(sorted(config.hosts)))
            data_interface.set_uris(relation.id, config.uri_without_tls)

            if ext_tls_ca := self.state.tls.get_secret(internal=False, label_name=SECRET_CA_LABEL):
                data_interface.set_tls(relation.id, "True")
                data_interface.set_tls_ca(relation.id, ext_tls_ca)

            if not self.state.is_role(MongoDBRoles.MONGOS):
                data_interface.set_replset(
                    relation.id, config.replset or self.state.app_peer_data.replica_set
                )

    def is_group_entity_requested(self, relation: Relation) -> bool:
        """Returns True if a GROUP entity (i.e. a role) was requested on this relation."""
        data_interface = DatabaseProviderData(self.model, relation.name)
        return data_interface.fetch_relation_field(relation.id, "entity-type") == ENTITY_GROUP

    def is_user_entity_requested(self, relation: Relation) -> bool:
        """Returns True if an explicit USER entity was requested on this relation.

        Explicit USER entities (as opposed to the default/plain user-creation flow, where no
        `entity-type` is set at all) are not supported: only GROUP entities (roles) are.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        return data_interface.fetch_relation_field(relation.id, "entity-type") == ENTITY_USER

    def get_group_entity_roles(self, relation: Relation) -> list[DBPrivilege]:
        """Computes the roles a GROUP entity's role should inherit from `extra-group-roles`.

        Mirrors how `get_config` resolves `extra-user-roles` into `MongoConfiguration.
        supported_roles` for a relation user, reusing the same role mapping
        (`default` -> `readWrite`/`enableSharding` on the requested database, etc.)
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
        return config.supported_roles

    def get_group_entity_privileges(self, relation: Relation) -> list[dict]:
        """Computes the fine-grained privileges a GROUP entity's role should have.

        Parses `entity-permissions` (a JSON array of `{"resource_name": ..., "resource_type":
        ..., "privileges": [...]}` objects, shared generically by the client e.g. via
        data-integrator's `entity-permissions` config) into MongoDB `createRole` privilege
        documents: `{"resource": {"db": ..., "collection": ...}, "actions": [...]}`.

        `resource_type` must be either:
        - `"collection"`: scopes the privilege to `resource_name` within this relation's
          requested database (e.g. `{"db": database, "collection": resource_name}`).
        - `"database"`: scopes the privilege to the whole of `resource_name` (or, if empty,
          this relation's requested database), i.e. every collection in that database.

        Each entry's `privileges` list becomes that resource's `actions`.

        Raises:
            InvalidEntityPermissionsError: if `entity-permissions` isn't valid JSON, doesn't
                match the expected shape, or uses an unsupported `resource_type`.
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
                resource = {"db": database_name, "collection": resource_name}
            elif resource_type == "database":
                resource = {"db": resource_name or database_name, "collection": ""}
            else:
                raise InvalidEntityPermissionsError(
                    f"Unsupported resource_type '{resource_type}' for {relation}. "
                    "Expected 'collection' or 'database'."
                )

            if not actions or not isinstance(actions, list):
                raise InvalidEntityPermissionsError(
                    f"Invalid privileges list for resource '{resource_name}' on {relation}."
                )

            privileges.append({"resource": resource, "actions": actions})

        return privileges

    def get_requested_entity_name(self, relation: Relation) -> str | None:
        """Resolves the name of the GROUP entity requested on this relation.

        The requirer side (e.g. data-integrator) writes the requested entity's name and
        password into a Juju secret, and shares its id through the `requested-entity-secret`
        relation field. `DatabaseRequestedEvent` has a `requested_entity_secret_content`
        helper that does this resolution, but it's not available on
        `DatabaseEntityRequestedEvent` (the event we actually get for GROUP/entity requests),
        so we resolve it ourselves here.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        secret_uri = data_interface.fetch_relation_field(relation.id, "requested-entity-secret")
        if not secret_uri:
            return None

        try:
            content = self.state.get_secret_from_id(secret_uri)
        except (ValueError, ModelError, SecretNotFoundError) as e:
            logger.warning(
                "Unable to access requested-entity-secret for %s: %r", relation, e
            )
            return None

        if not (entity_name := content.get("entity-name")):
            logger.warning("Invalid requested-entity-secret for %s: no entity name", relation)
            return None

        return entity_name

    def add_role(
        self,
        relation: Relation,
        roles: list[DBPrivilege] | None = None,
        privileges: list[dict] | None = None,
    ) -> None:
        """Creates a MongoDB role for a GROUP entity requested on a relation.

        Unlike a relation user, a GROUP entity is not given its own login credentials. We only
        create a role here, with `roles` describing which built-in/inherited privileges it
        grants (e.g. `readWrite` on the requested database), and `privileges` describing any
        additional fine-grained, per-resource privileges requested via `entity-permissions`
        (see `get_group_entity_privileges`). The role can then be assigned to users that are
        authenticated and managed outside of this relation (e.g. via LDAP/x509), matching that
        group.

        The role is named after the entity name requested by the client (resolved via
        `get_requested_entity_name`), not after the relation, since that name is meant to be
        shared/referenced outside of this relation.

        Once created, confirms the entity to the requirer via `set_entity_credentials` (and
        the usual `database`/`endpoints`/`tls`/`replset` fields), so the `database_entity_
        created` event fires on their side.

        Args:
            relation: the relation the GROUP entity was requested on.
            roles: list of roles this role should inherit privileges from.
            privileges: list of fine-grained privilege documents this role should be
                directly granted, on top of `roles`.

        Raises:
            DatabaseRequestedHasNotRunYetError: if the requested entity name can't be resolved
                yet (e.g. the secret isn't readable/granted yet).
            RoleNameConflictError: if the requested entity name is reserved, or already
                claimed by another relation.
        """
        role_name = self.get_requested_entity_name(relation)
        if not role_name:
            logger.info(f"Requested entity name for {relation} is not available yet, skipping.")
            raise DatabaseRequestedHasNotRunYetError

        data_interface = DatabaseProviderData(self.model, relation.name)
        managed_roles = self.state.app_peer_data.managed_roles

        if managed_roles.get(str(relation.id)) != role_name:
            self.assert_role_name_available(role_name)

        with MongoConnection(self.state.mongo_config) as mongo:
            logger.info("Create relation role: %s", role_name)
            mongo.create_role(role_name=role_name, privileges=privileges, roles=roles)

        managed_roles[str(relation.id)] = role_name
        self.state.app_peer_data.managed_roles = managed_roles

        # Confirm the entity (role) creation back to the requirer. Unlike a relation user, a
        # GROUP entity isn't given its own login credentials, so we share its name but no
        # password (mirrors `add_user`'s `set_credentials`, using `set_entity_credentials`).
        database_name = data_interface.fetch_relation_field(relation.id, "database")
        data_interface.set_database(relation.id, database_name)
        data_interface.set_entity_credentials(relation.id, entity_name=role_name)

        if self.state.is_role(MongoDBRoles.CONFIG_SERVER):
            return

        data_interface.set_endpoints(relation.id, ",".join(sorted(self.state.hosts_for(relation))))

        if ext_tls_ca := self.state.tls.get_secret(internal=False, label_name=SECRET_CA_LABEL):
            data_interface.set_tls(relation.id, "True")
            data_interface.set_tls_ca(relation.id, ext_tls_ca)

        if not self.state.is_role(MongoDBRoles.MONGOS):
            data_interface.set_replset(relation.id, self.state.app_peer_data.replica_set)

    def update_role(self, relation: Relation) -> None:
        """Re-applies a GROUP entity's role privileges/roles after they've changed.

        `add_role` only creates the role once: MongoDB's `createRole` silently no-ops on an
        already-existing role (see `MongoConnection.create_role`), so it can't be used to
        apply a changed `entity-permissions` value. This method is the counterpart used on
        `database_entity_permissions_changed`, recomputing the full desired `roles`/
        `privileges` (from `extra-group-roles`/`entity-permissions`) and pushing them via
        `MongoConnection.update_role` (MongoDB's `updateRole`, which replaces both fields
        wholesale, matching that `entity-permissions` is itself always a full replacement
        value rather than an incremental grant/revoke).

        Does nothing if this relation doesn't have a role we manage yet (e.g. the initial
        `database_entity_requested` hasn't been handled by `add_role` yet).

        Raises:
            InvalidEntityPermissionsError: if the new `entity-permissions` value can't be
                parsed/applied.
        """
        role_name = self.state.app_peer_data.managed_roles.get(str(relation.id))
        if not role_name:
            logger.info(f"No managed role for {relation} yet, skipping update.")
            return

        roles = self.get_group_entity_roles(relation)
        privileges = self.get_group_entity_privileges(relation)

        with MongoConnection(self.state.mongo_config) as mongo:
            logger.info("Update relation role: %s", role_name)
            mongo.update_role(role_name=role_name, privileges=privileges, roles=roles)

    def assert_role_name_available(self, role_name: str) -> None:
        """Raises if `role_name` can't be used for a (new) GROUP entity's role.

        Enforces, in order:
        1. The name isn't reserved (a MongoDB built-in role, or one of the charm's own
           internal custom roles - see `RESERVED_ROLE_NAMES`).
        2. The name isn't already claimed by another relation (first relation to request a
           given name wins; tracked via `managed_roles`).
        3. As defense in depth, the role doesn't already exist in MongoDB at all (catches
           roles created outside of this mechanism entirely, e.g. manually by an operator, or
           orphaned leftovers we lost track of).

        This is only meant to guard a *new* claim: callers must skip it when `role_name` is
        already the one this exact relation owns (idempotent re-runs).

        Raises:
            RoleNameConflictError: if any of the above checks fail.
        """
        if role_name in RESERVED_ROLE_NAMES:
            raise RoleNameConflictError(
                f"'{role_name}' is a reserved role name and cannot be used by a relation."
            )

        if role_name in self.state.app_peer_data.managed_roles.values():
            raise RoleNameConflictError(f"'{role_name}' is already in use by another relation.")

        with MongoConnection(self.state.mongo_config) as mongo:
            if mongo.role_exists(role_name):
                raise RoleNameConflictError(
                    f"'{role_name}' already exists and isn't managed by this relation."
                )

    def update_user(self, relation: Relation) -> None:
        """Update the user for this relation."""
        data_interface = DatabaseProviderData(
            self.model,
            relation.name,
        )

        username = f"relation-{relation.id}"
        password = data_interface.fetch_my_relation_field(relation.id, "password")

        with MongoConnection(self.state.mongo_config) as mongo:
            has_user = mongo.user_exists(username)

        # Don't update a user that doesn't exist
        if not has_user:
            return

        with MongoConnection(self.state.mongo_config) as mongo:
            config = self.get_config(
                username,
                password,
                data_interface,
                relation,
            )

            logger.info("Update relation user: %s on %s", config.username, config.database)
            mongo.update_user(config)
            logger.info("Updating relation data according to diff")

    def remove_user(self, relation: Relation):
        """Removes a user from Charmed MongoDB.

        Note this only removes users that this application of Charmed MongoDB is responsible for
        managing. It won't remove:
        1. users created from other applications
        2. users created from other mongos routers. The removal of these is
        triggered by the config-server in the case that the mongos and
        config-server integration is prematurely removed.

        Raises:
            PyMongoError
        """
        username = f"relation-{relation.id}"
        managed_users = self.state.app_peer_data.managed_users
        mongo_config = self.state.mongo_config

        # Skip our user.
        if self.state.is_role(MongoDBRoles.MONGOS) and username == mongo_config.username:
            return

        # Nothing to do if it's not a user we're managing.
        if username not in managed_users:
            return

        with MongoConnection(self.state.mongo_config) as mongo:
            has_user = mongo.user_exists(username)

        # Don't remove a user that doesn't exist
        if not has_user:
            return

        # Dropping the admin-user for mongos-k8s-router is done by mongos-k8s charm.
        if self.substrate == Substrates.K8S and self.state.is_role(MongoDBRoles.CONFIG_SERVER):
            logger.info("K8s routers will remove themselves.")
            managed_users.remove(username)
            self.state.app_peer_data.managed_users = managed_users
            return

        with MongoConnection(mongo_config) as mongo:
            logger.info("Remove relation user: %s", username)
            mongo.drop_user(username)
            managed_users.remove(username)
        self.state.app_peer_data.managed_users = managed_users

    def remove_role(self, relation: Relation) -> None:
        """Removes the role associated to this relation from Charmed MongoDB.

        Note this only removes roles that this application of Charmed MongoDB is responsible
        for managing. It won't remove roles created from other applications.

        Raises:
            PyMongoError
        """
        managed_roles = self.state.app_peer_data.managed_roles
        role_name = managed_roles.get(str(relation.id))

        # Nothing to do if we never created a role for this relation.
        if not role_name:
            return

        with MongoConnection(self.state.mongo_config) as mongo:
            has_role = mongo.role_exists(role_name)

        # Don't remove a role that doesn't exist
        if has_role:
            with MongoConnection(self.state.mongo_config) as mongo:
                logger.info("Remove relation role: %s", role_name)
                mongo.drop_role(role_name)

        managed_roles.pop(str(relation.id), None)
        self.state.app_peer_data.managed_roles = managed_roles

    def update_app_relation_data(self, relation: Relation) -> None:
        """Helper function to update this application relation data."""
        if not self.charm.unit.is_leader():
            return
        if not self.state.db_initialised:
            logger.info("Not updating client databag, db is not initialised")
            return
        if self.state.is_role(MongoDBRoles.SHARD):
            logger.debug("Not updating client databag, role is shard")
            return
        if self.state.is_role(MongoDBRoles.CONFIG_SERVER):
            logger.debug("Not updating client databag, role is config-server")
            return
        data_interface = DatabaseProviderData(self.model, relation.name)
        if not data_interface.fetch_relation_field(relation.id, "database"):
            return
        username = data_interface.fetch_my_relation_field(relation.id, "username")
        password = data_interface.fetch_my_relation_field(relation.id, "password")
        if not username or not password:
            username = username or f"relation-{relation.id}"
            password = password or self.workload.generate_password()
            # Only set some of it was missing.
            data_interface.set_credentials(
                relation.id,
                username,
                password,
            )
        config = self.get_config(
            username,
            password,
            data_interface,
            relation,
        )
        self.update_app_relation_data_for_config(relation, config)

    def update_app_relation_data_for_config(self, relation: Relation, config: MongoConfiguration):
        """Updates the data for a given config."""
        data_interface = DatabaseProviderData(self.model, relation.name)
        endpoints = data_interface.fetch_my_relation_field(relation.id, "endpoints") or ""
        uris = data_interface.fetch_my_relation_field(relation.id, "uris")
        database = data_interface.fetch_my_relation_field(relation.id, "database")
        username = data_interface.fetch_my_relation_field(relation.id, "username")
        password = data_interface.fetch_my_relation_field(relation.id, "password")

        if not username or not password:
            data_interface.set_credentials(
                relation.id,
                config.username,
                config.password,
            )
        if config.hosts != set(endpoints.split(",")):
            data_interface.set_endpoints(
                relation.id,
                ",".join(sorted(config.hosts)),
            )
        if config.uri_without_tls != uris:
            data_interface.set_uris(
                relation.id,
                config.uri_without_tls,
            )
        if config.database != database:
            data_interface.set_database(
                relation.id,
                config.database,
            )

        if ext_tls_ca := self.state.tls.get_secret(internal=False, label_name=SECRET_CA_LABEL):
            data_interface.set_tls(relation.id, "True")
            data_interface.set_tls_ca(relation.id, ext_tls_ca)

    def update_app_relation_data_for_entity(
        self, relation: Relation, entity_name: str, config: MongoConfiguration
    ) -> None:
        """Updates the relation data for a GROUP entity created on our behalf.

        Used by VM mongos: unlike `update_app_relation_data_for_config` (which shares mongos'
        own router username/password), a GROUP entity's role was actually created by the
        config-server (forwarded through the cluster relation - see `MongosOperator.
        _forward_group_entity_request`), so there are no login credentials of our own to
        share here, only the resolved entity (role) name.
        """
        data_interface = DatabaseProviderData(self.model, relation.name)
        endpoints = data_interface.fetch_my_relation_field(relation.id, "endpoints") or ""
        database = data_interface.fetch_my_relation_field(relation.id, "database")
        existing_entity_name = data_interface.fetch_my_relation_field(relation.id, "entity-name")

        if existing_entity_name != entity_name:
            data_interface.set_entity_credentials(relation.id, entity_name=entity_name)

        if config.hosts != set(endpoints.split(",")):
            data_interface.set_endpoints(relation.id, ",".join(sorted(config.hosts)))

        requested_database = data_interface.fetch_relation_field(relation.id, "database")
        if requested_database and requested_database != database:
            data_interface.set_database(relation.id, requested_database)

        if ext_tls_ca := self.state.tls.get_secret(internal=False, label_name=SECRET_CA_LABEL):
            data_interface.set_tls(relation.id, "True")
            data_interface.set_tls_ca(relation.id, ext_tls_ca)

    def get_config(
        self,
        username: str,
        password: str | None,
        data_inteface: DatabaseProviderData,
        relation: Relation,
    ) -> MongoConfiguration:
        """."""
        if not password:
            password = self.workload.generate_password()
        database_name = data_inteface.fetch_relation_field(relation.id, "database")
        roles = data_inteface.fetch_relation_field(relation.id, "extra-user-roles") or "default"
        if not database_name or not roles:
            raise Exception("Missing database name or roles.")

        mongo_args = {
            "database": database_name,
            "username": username,
            "password": password,
            "hosts": self.state.hosts_for(relation),
            "roles": set(roles.split(",")),
            "tls_enabled": False,
            "port": self.state.host_port,
        }
        if not self.state.is_role(MongoDBRoles.MONGOS):
            mongo_args["replset"] = self.state.app_peer_data.replica_set
        return from_dict(data_class=MongoConfiguration, data=mongo_args)

    def set_election_priority(self, priority: int):
        """Sets the election priority."""
        with MongoConnection(self.state.mongo_config) as mongo:
            mongo.set_replicaset_election_priority(priority=priority)

    def remove_replset_member(self) -> None:  # pragma: nocover
        """Remove a unit from the replicaset."""
        with MongoConnection(self.state.mongo_config) as mongo:
            mongo.remove_replset_member(self.state.unit_peer_data.internal_address)

    def process_added_units(self) -> None:
        """Adds units to replica set."""
        with MongoConnection(self.state.mongo_config) as mongo:
            replset_members = mongo.get_replset_members()
            config_hosts = mongo.config.hosts
            # compare set of mongod replica set members and juju hosts to avoid the unnecessary
            # reconfiguration.
            if replset_members == config_hosts:
                return

            for member in config_hosts - replset_members:
                logger.info("Adding %s to replica set", member)
                mongo.add_replset_member(member)

    def get_draining_shards(
        self, shard_name: str, config: MongoConfiguration | None = None
    ) -> list[str]:
        """Returns the shard that is currently draining."""
        with MongoConnection(config or self.state.mongos_config) as mongo:
            draining_shards = mongo.get_draining_shards(shard_name=shard_name)

            # in theory, this should always be a list of one. But if something has gone wrong we
            # should take note and log it
            if len(draining_shards) > 1:
                logger.error("Multiple shards draining at the same time.")

            return draining_shards

    def get_statuses(self, scope: Scope, recompute: bool = False) -> list[StatusObject]:  # noqa: C901 (this function is complex but we can't reduce its complexity easily enough)
        """Generates the status of a unit based on its status reported by mongod."""
        charm_statuses: list[StatusObject] = []

        if not recompute:
            return self.state.statuses.get(scope=scope, component=self.name).root

        if not self.state.db_initialised:
            return [MongodStatuses.WAITING_REPL_SET_INIT.value]

        if scope == "app":
            return []

        if not self.mongod_ready():
            return [MongodStatuses.NOT_READY.value]

        try:
            with MongoConnection(self.state.mongo_config) as mongo:
                replset_status = mongo.get_replset_status()

            replica_status = replset_status.get(self.state.unit_peer_data.internal_address, "")

            match replica_status:
                case "":
                    return [MongodStatuses.ADDING_MEMBER.value]
                case "PRIMARY":
                    charm_statuses.append(MongodStatuses.PRIMARY.value)
                case "SECONDARY":
                    charm_statuses.append(MongodStatuses.SECONDARY.value)
                case "STARTUP" | "STARTUP2" | "ROLLBACK" | "RECOVERING":
                    return [MongodStatuses.SYNCING_MEMBER.value]
                case "REMOVED":
                    return [MongodStatuses.REMOVING_MEMBER.value]
                case _:
                    return [MongodStatuses.replset_status(replica_status)]

            charm_statuses.extend(self.get_leader_statuses())
            return charm_statuses

        except ServerSelectionTimeoutError as e:
            # Usually it is due to ReplicaSetNoPrimary
            logger.debug(f"Got error {e} while checking replica set status")
            return [MongodStatuses.WAITING_ELECTION.value]
        except AutoReconnect as e:
            # AutoReconnect is raised when a connection to the database is lost and an attempt to
            # auto-reconnect will be made by pymongo.
            logger.debug("Got error: %s, while checking replica set status", str(e))
            return [MongodStatuses.WAITING_RECONNECTION.value]
        except OperationFailure as e:
            logger.warning("Authentication Failed: %s", e, exc_info=True)
            return [MongodStatuses.WAITING_RECONFIG.value]
        except MissingCredentialsError as e:
            logger.warning("Missing credentials: %s", e, exc_info=True)
            return [MongodStatuses.WAITING_CREDENTIALS.value]

    def get_leader_statuses(self) -> list[StatusObject]:
        """Returns statuses that juju leader can retrieve for mongo."""
        charm_statuses: list[StatusObject] = []

        if not self.charm.unit.is_leader():
            return charm_statuses

        try:
            with MongoConnection(self.state.mongo_config) as mongo:
                replset_members = mongo.get_replset_members()
                config_hosts = mongo.config.hosts
                if replset_members != config_hosts:
                    return [MongodStatuses.WAITING_RECONFIG.value]
        except PyMongoError as e:
            logger.error("Error checking members, %s", e)
            return [MongodStatuses.WAITING_RECONFIG.value]

        return charm_statuses

    def set_feature_compatibility_version(self, feature_version: str) -> None:
        """Sets the mongos feature compatibility version."""
        if self.state.is_role(MongoDBRoles.REPLICATION):
            config = self.state.mongo_config
        elif self.state.is_role(MongoDBRoles.CONFIG_SERVER):
            config = self.state.mongos_config
        else:
            return
        with MongoConnection(config) as mongos:
            mongos.client.admin.command(
                "setFeatureCompatibilityVersion", value=feature_version, confirm=True
            )

    def step_down_primary_and_wait_reelection(self):
        """Steps down the current primary and waits for a new one to be elected."""
        if len(self.state.internal_hosts) < 2:
            logger.warning(
                "No secondaries to become primary - upgrading primary without electing a new one, expect downtime."
            )
            return

        old_primary = self.dependent.primary_unit_name  # type: ignore
        with MongoConnection(self.state.mongo_config) as mongod:
            mongod.step_down_primary()

        for attempt in Retrying(stop=stop_after_attempt(30), wait=wait_fixed(1), reraise=True):
            with attempt:
                new_primary = self.dependent.primary_unit_name  # type: ignore
                if new_primary == old_primary:
                    raise FailedToElectNewPrimaryError()

    def _compute_auth_restrictions(
        self, relation: Relation, data_interface: DatabaseProviderData
    ) -> list[AuthRestrictions]:
        """Compute the correct auth restriction rules."""
        # No juju spaces support on K8S.
        if self.substrate == Substrates.K8S:
            return []

        external_connectivity: bool = json.loads(
            data_interface.fetch_relation_field(relation.id, "external-node-connectivity")
            or "false"
        )
        # No restriction on external connectivity for now.
        if external_connectivity:
            return []
        # We can't enforce rules on sharded deployments due to
        # - No support for socket connection
        # - Otherwise it's external connectivity, hence already handled.
        if self.state.is_cluster_component:
            return []

        ip_list = [
            self.state.unit_peer_data_for(unit, relation).internal_address
            for unit in relation.units
        ]

        return [
            AuthRestrictions(
                clientSource=cidrs(network_for_relation(relation).bind_addresses),
                serverAddress=cidrs(self.state.peer_network().bind_addresses),
            ),
            AuthRestrictions(
                clientSource=[get_cidr_for_ip_list(ip_list)],
                serverAddress=cidrs(self.state.peer_network().bind_addresses),
            ),
            AuthRestrictions(
                clientSource=cidrs(self.state.peer_network().bind_addresses),
                serverAddress=cidrs(self.state.peer_network().bind_addresses),
            ),
        ]

    def get_unwanted_replicaset_members(self) -> set[str]:
        """Return replica set members that are no longer part of the desired config."""
        with MongoConnection(self.state.mongo_config) as mongo:
            return mongo.get_replset_members() - mongo.config.hosts

    def remove_replset_members(self, members: set[str]) -> None:
        """Remove the given members from the replica set configuration.

        Raises:
        NotReadyError: If MongoDB is not ready to process the removal
            (e.g. another removal is in progress).
        PyMongoError: If an error occurs while communicating with MongoDB.
        """
        with MongoConnection(self.state.mongo_config) as mongo:
            for member in members:
                logger.info("Removing %s from replica set", member)
                mongo.remove_replset_member(member)

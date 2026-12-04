#!/usr/bin/env python3
# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""File containing all possible statuses for Mongo* charms.

TODO (Future PR(s)):
- Add all statuses here
- Update to be consistent with the spec

Note: The structure of this file is subject to change, as the implementation spec is still in
progress. However the idea that all statuses belong in one file holds true regardless of the spec.
"""

from enum import Enum

from data_platform_helpers.advanced_statuses.models import StatusObject

from single_kernel_mongo.exceptions import (
    EntityError,
    InvalidEntityNameError,
    InvalidEntityPermissionsError,
    InvalidEntityRolesError,
    RoleNameChangedError,
    RoleNameConflictError,
)


class MongoDBStatuses(Enum):
    """MongoDB related statuses."""

    # STATE statuses:
    WAITING_FOR_MONGODB_START = StatusObject(
        status="waiting",
        message="Waiting for mongod to start...",
        check="MongoDB process status check.",
    )
    WAITING_FOR_EXPORTER_START = StatusObject(
        status="waiting",
        message="Waiting for mongodb-exporter to start...",
        check="MongoDB Exporter status check.",
    )
    WAITING_FOR_RESTART = StatusObject(
        status="waiting",
        message="Waiting for MongoDB restart.",
    )
    INVALID_SHARDING_REL = StatusObject(
        status="blocked",
        message="The sharding interface cannot be used by replica sets.",
        short_message="Invalid sharding relation.",
        check="Relation validation.",
        action="Remove the relation on the shards interface (config-server or sharding relation) from this application.",
    )
    INVALID_CFG_SRV_ON_SHARD_REL = StatusObject(
        status="blocked",
        message="The config-server interface cannot be used by shards.",
        short_message="Invalid config-server relation.",
        check="Relation validation.",
        action="Remove the relation on the config-server interface from this application.",
    )
    INVALID_SHARD_ON_CFG_SRV_REL = StatusObject(
        status="blocked",
        message="The sharding interface cannot be used by a config-server.",
        short_message="Invalid sharding relation.",
        check="Relation validation.",
        action="Remove the relation on the sharding interface from this application.",
    )
    INVALID_MONGOS_REL = StatusObject(
        status="blocked",
        message="The cluster relation can only be used by config servers.",
        short_message="Invalid cluster relation.",
        check="Relation validation.",
        action="Remove the cluster relation (config-server interface) from this application.",
    )
    INVALID_S3_REL = StatusObject(
        status="blocked",
        message="The s3-credentials relation can only be used by config servers or replica sets.",
        short_message="Invalid s3-credentials relation.",
        check="Relation validation.",
        action="Remove the s3-credentials relation (s3 interface) from this application.",
    )
    INVALID_GCS_REL = StatusObject(
        status="blocked",
        message="The gcs-credentials relation can only be used by config servers or replica sets.",
        short_message="Invalid gcs-credentials relation.",
        check="Relation validation.",
        action="Remove the gcs-credentials relation (GCS interface) from this application.",
    )
    INVALID_DB_REL = StatusObject(
        status="blocked",
        message="The database relation cannot be used by sharding components (shards or config servers).",
        short_message="Invalid database relation.",
        check="Relation validation.",
        action="Remove the database relation (mongodb_client interface) from this application.",
    )

    # RUNNING statuses:
    STARTING_MONGODB = StatusObject(
        status="maintenance", message="Starting MongoDB.", running="blocking"
    )
    INVALID_ROLE = StatusObject(
        status="blocked",
        message="The role config option is invalid.",
        check="Config validation failed.",
        action="Set the role config to a valid value: `replication`, `shard` or `config-server`.",
        running="blocking",
    )
    WAITING_SYNC_REMOVAL = StatusObject(
        status="waiting",
        message="Waiting for lock to remove replica set.",
        running="blocking",
    )
    RESTARTING = StatusObject(
        status="maintenance",
        message="Restarting MongoDB.",
        running="blocking",
    )


class MongosStatuses(Enum):
    """Mongos related statuses."""

    CONNECTING_TO_CONFIG_SERVER = StatusObject(
        status="waiting",
        message="Connecting to config-server...",
        check="mongos process status check.",
    )
    WAITING_FOR_SECRETS = StatusObject(
        status="waiting",
        message="Waiting for config-server secrets...",
        check="Cluster relation validation.",
    )
    WAITING_FOR_MONGOS_START = StatusObject(
        status="waiting",
        message="Waiting for mongos to start...",
        check="mongos process status check.",
    )
    WAITING_FOR_RESTART = StatusObject(
        status="waiting",
        message="Waiting for mongos restart.",
    )
    INVALID_REL = StatusObject(
        status="blocked",
        message="The relation is invalid.",
        check="Mongos charm relation check",
        action="Remove the relation on mongos",
    )
    INVALID_EXPOSE_EXTERNAL = StatusObject(
        status="blocked",
        message="The expose-external config option is invalid. Valid options are `nodeport` and `none`.",
        short_message="Invalid expose-external config.",
        check="Config validation failed.",
        action="Set the expose-external config to a valid value: `nodeport` or `none`.",
    )
    MISSING_PEER_TLS_REL = StatusObject(
        status="blocked",
        message="Peer TLS must be enabled in mongos, since it is enabled on the config-server in the cluster relation.",
        short_message="Missing peer-certificates relation.",
        check="Relation validation failed.",
        action="Add the peer-certificates relation to mongos.",
    )
    INVALID_PEER_TLS_REL = StatusObject(
        status="blocked",
        message="Peer TLS must be disabled in mongos, since it is disabled on the config-server in the cluster relation.",
        short_message="Invalid peer-certificates relation.",
        check="Relation validation failed.",
        action="Remove the peer-certificates relation from this application.",
    )
    MISSING_CLIENT_TLS_REL = StatusObject(
        status="blocked",
        message="Client TLS must be enabled in mongos, since it is enabled on the config-server in the cluster relation.",
        short_message="Missing client-certificates relation.",
        check="Relation validation failed.",
        action="Add the client-certificates relation to mongos.",
    )
    INVALID_CLIENT_TLS_REL = StatusObject(
        status="blocked",
        message="Client TLS must be disabled in mongos, since it is disabled on the config-server in the cluster relation.",
        short_message="Invalid client-certificates relation.",
        check="Relation validation failed.",
        action="Remove the client-certificates relation from this application.",
    )
    PEER_CA_MISMATCH = StatusObject(
        status="blocked",
        message="The mongos peer CA and Config-Server peer CA don't match.",
        short_message="Peer CA mismatch.",
        check="Relation validation failed.",
        action="Verify the certificates relations. Use the same CA for all cluster components.",
    )
    CLIENT_CA_MISMATCH = StatusObject(
        status="blocked",
        message="The mongos client CA and Config-Server client CA don't match.",
        short_message="Client CA mismatch.",
        check="Relation validation failed.",
        action="Verify the certificates relations. Use the same CA for all cluster components.",
    )
    MONGOS_NOT_STARTED = StatusObject(status="waiting", message="Waiting to start mongos...")
    MISSING_CONF_SERVER_REL = StatusObject(
        status="blocked",
        message="The cluster relation with the config-server is missing.",
        short_message="Missing cluster relation.",
        check="Relation validation failed.",
        action="Add the cluster relation (config-server interface) to mongos.",
    )

    # Running statuses:
    STARTING_MONGOS = StatusObject(
        status="maintenance", message="Starting mongos.", running="blocking"
    )
    RESTARTING = StatusObject(
        status="maintenance",
        message="Restarting mongos.",
        running="blocking",
    )

    @classmethod
    def missing_tls(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.MISSING_PEER_TLS_REL.value
        return cls.MISSING_CLIENT_TLS_REL.value

    @classmethod
    def invalid_tls(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.INVALID_PEER_TLS_REL.value
        return cls.INVALID_CLIENT_TLS_REL.value

    @classmethod
    def incompatible_ca(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.PEER_CA_MISMATCH.value
        return cls.CLIENT_CA_MISMATCH.value


class CharmStatuses(Enum):
    """Charm Statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    FAILED_SERVICES_START = StatusObject(
        status="blocked",
        message="Failed to start services. Retrying...",
        action="Check logs for more information.",
    )
    MONGODB_NOT_INSTALLED = StatusObject(
        status="waiting", message="Waiting for MongoDB to be installed..."
    )

    # RUNNING Statuses
    INSTALLING_MONGODB = StatusObject(
        status="maintenance", message="Installing MongoDB...", running="blocking"
    )
    DEPLOYED_WITHOUT_TRUST = StatusObject(
        status="blocked",
        message="Charm deployed without `trust` option.",
        action="Run `juju trust --scope=cluster <application-name>`.",
        running="async",
    )


class EntityStatuses(Enum):
    """Entity related statuses."""

    UNSUPPORTED_ENTITY_TYPE = StatusObject(
        status="blocked",
        message="Requested entity-type USER is not supported, only GROUP is.",
        short_message="Unsupported entity-type.",
        check="Relation validation.",
        action="Remove the relation and create a new one with entity-type=GROUP (or no entity-type) instead.",
    )
    ENTITY_TYPE_ADDED_LATE = StatusObject(
        status="blocked",
        message="entity-type was set after this relation was already established as a plain user.",
        short_message="entity-type added too late.",
        check="Relation validation.",
        action="Remove the relation and create a new one with entity-type set from the start.",
    )
    ENTITY_NAME_CONFLICT = StatusObject(
        status="blocked",
        message="Requested GROUP entity name is reserved or already in use by another relation.",
        short_message="Entity name conflict.",
        check="Relation validation.",
        action="Remove the relation and create a new one with a different (unused, non-reserved) entity name.",
    )
    INVALID_ENTITY_PERMISSIONS = StatusObject(
        status="blocked",
        message="Requested entity-permissions could not be parsed or applied.",
        short_message="Invalid entity-permissions.",
        check="Relation validation.",
        action="Fix the entity-permissions value. See unit logs for details.",
    )
    INVALID_ENTITY_NAME = StatusObject(
        status="blocked",
        message="Requested GROUP entity's secret content doesn't have a valid entity-name.",
        short_message="Invalid entity-name.",
        check="Relation validation.",
        action="Fix the requested entity's secret content. See unit logs for details.",
    )
    INVALID_ENTITY_ROLES = StatusObject(
        status="blocked",
        message="Requested extra-group-roles contains an unsupported role name.",
        short_message="Invalid extra-group-roles.",
        check="Relation validation.",
        action="Fix the extra-group-roles value. See unit logs for details.",
    )
    ROLE_NAME_CHANGED = StatusObject(
        status="blocked",
        message="Requested GROUP entity name changed after the role was already created.",
        short_message="Entity name changed.",
        check="Relation validation.",
        action="Remove the relation and create a new one if you need a different entity name.",
    )

    @staticmethod
    def _entity_error_statuses() -> dict[type[EntityError], "EntityStatuses"]:
        """Maps each `EntityError` subclass to the status it should produce."""
        return {
            RoleNameConflictError: EntityStatuses.ENTITY_NAME_CONFLICT,
            RoleNameChangedError: EntityStatuses.ROLE_NAME_CHANGED,
            InvalidEntityPermissionsError: EntityStatuses.INVALID_ENTITY_PERMISSIONS,
            InvalidEntityNameError: EntityStatuses.INVALID_ENTITY_NAME,
            InvalidEntityRolesError: EntityStatuses.INVALID_ENTITY_ROLES,
        }

    @staticmethod
    def status_for_entity_error(error: EntityError) -> StatusObject:
        """Returns the status to set for a caught `EntityError` (or one of its subclasses)."""
        return EntityStatuses._entity_error_statuses()[type(error)].value


class TLSStatuses(Enum):
    """TLS statuses."""

    INVALID_PEER_PRIVATE_KEY = StatusObject(
        status="blocked",
        message="Invalid peer private key",
        check="Peer private key format validation failed",
        action="Update the peer private key secret.",
    )
    INVALID_CLIENT_PRIVATE_KEY = StatusObject(
        status="blocked",
        message="Invalid client private key",
        check="Client private key format validation failed.",
        action="Update the client privatekey secret.",
    )
    DISABLING_PEER_TLS = StatusObject(
        status="maintenance",
        message="Disabling peer TLS...",
        check="Peer certificates relation (tls-certificates interface) removed.",
        running="blocking",
    )
    DISABLING_CLIENT_TLS = StatusObject(
        status="maintenance",
        message="Disabling client TLS...",
        check="Client certificates relation (tls-certificates interface) removed.",
        running="blocking",
    )
    # Enabling TLS takes a while because we wait for multiple certs so it's
    # async to span over multiple events.
    ENABLING_TLS = StatusObject(
        status="maintenance",
        message="Enabling TLS...",
        check="Certificates relation (tls-certificates interface) added.",
        running="async",
    )


class BackupStatuses(Enum):
    """Backup manager related statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    MUTUALLY_EXCLUSIVE = StatusObject(
        status="blocked",
        message="Only one storage relation allowed.",
        action="Remove one of the relations gcs-credentials or s3-credentials.",
        check="Check that gcs and s3 relations are mutually exclusive.",
    )
    # note unlike other daemons (exporter and mongod) this status belongs to the backup manager
    # since certain configurations are required for pbm to be active and running.
    WAITING_FOR_PBM_START = StatusObject(status="waiting", message="Waiting for PBM to start...")

    @staticmethod
    def pbm_missing_conf(storage: str) -> StatusObject:
        """Returns the status templated for when some configuration is missing."""
        return StatusObject(
            status="blocked",
            message=f"Missing configurations in the {storage}-credentials relation.",
            short_message=f"Missing {storage.upper()} configurations.",
            action=f"Check the logs and verify the configuration in the {storage.upper()}-credentials relation ({storage} interface).",
            check=f"{storage.upper()} configuration validation failed.",
        )

    @staticmethod
    def pbm_incompatible_conf(storage: str) -> StatusObject:
        """Returns the status templated for when some configuration is invalid."""
        return StatusObject(
            status="blocked",
            message=f"Incompatible {storage.upper()} config options.",
            action=f"Check the logs and verify the configuration in the {storage}-credentials relation ({storage} interface).",
            check=f"{storage.upper()} configuration validation failed.",
        )

    @staticmethod
    def pbm_incorrect_creds(storage: str) -> StatusObject:
        """Returns the status templated for when the credentials are invalid."""
        return StatusObject(
            status="blocked",
            message=f"Incorrect {storage.upper()} credentials.",
            action=f"Check the configuration in the {storage}-credentials relation ({storage} interface).",
            check=f"{storage.upper()} configuration validation failed.",
        )

    @staticmethod
    def pbm_unknown_error(storage: str) -> StatusObject:
        """Returns the status templated for when an unknown PBM error happens."""
        return StatusObject(
            status="blocked",
            message="Unknown PBM error, check logs.",
            action=f"Check the logs and verify the configuration in the {storage}-credentials relation ({storage} interface).",
            check="PBM error found.",
        )

    @staticmethod
    def cant_configure(storage: str) -> StatusObject:
        """Returns the status templated for when PBM fails to configure."""
        return StatusObject(
            status="blocked",
            message=f"Failed to configure {storage.upper()} backup options.",
            short_message=f"Invalid {storage.upper()} configuration.",
            action=f"Check the logs and verify the configuration in the {storage}-credentials relation ({storage.upper()} interface).",
            check=f"{storage.upper()} configuration validation failed.",
        )

    @staticmethod
    def failed_to_create_bucket(storage: str) -> StatusObject:
        """Returns the status templated for when PBM fails to create the bucket."""
        return StatusObject(
            status="blocked",
            message=f"Failed to create {storage.upper()} bucket.",
            action=f"Check the logs and verify the configuration in the {storage}-credentials relation ({storage} interface).",
            check=f"{storage.upper()} bucket creation failed.",
        )

    # Running status
    @staticmethod
    def pbm_waiting_to_sync(storage: str) -> StatusObject:
        """Returns the status templated for when PBM is waiting to sync the configuration."""
        return StatusObject(
            status="waiting",
            message=f"Waiting to sync {storage.upper()} configurations...",
            running="async",
        )

    ACTION_RUNNING = StatusObject(
        status="waiting",
        message="Waiting for backup/restore to finish before removing the relation",
        running="blocking",
    )

    @staticmethod
    def backup_running(backup_id: str) -> StatusObject:
        """Returns backup starting status based on id."""
        return StatusObject(
            status="maintenance",
            message=f"Backup started/running, backup id: '{backup_id}'",
            short_message="Backing up...",
            running="async",
        )

    @staticmethod
    def restore_running(backup_id: str) -> StatusObject:
        """Returns restore starting status based on id."""
        return StatusObject(
            status="maintenance",
            message=f"Restore started/running, backup id: '{backup_id}'",
            short_message="Restoring...",
            running="async",
        )


class ConfigServerStatuses(Enum):
    """Config server statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    SYNCING_PASSWORDS = StatusObject(
        status="waiting",
        message="Waiting for passwords to be synced across the cluster...",
        short_message="Syncing passwords...",
    )
    # todo consider this status to be put in charm
    MONGOS_NOT_RUNNING = StatusObject(status="waiting", message="Internal mongos is not running...")
    MISSING_CONF_SERVER_REL = StatusObject(
        status="blocked",
        message="Missing relation to shard(s).",
        check="Relation validation failed.",
        action="Add the config-server relation to the config-server.",
    )

    @staticmethod
    def adding_shard(shard: str) -> StatusObject:
        """Returns add shard status."""
        return StatusObject(
            status="maintenance",
            message=f"Adding shard {shard} to config-server...",
            short_message="Adding shard to config-server...",
            running="blocking",
        )

    @staticmethod
    def waiting_to_add_shard(shard: str) -> StatusObject:
        """Returns a waiting to add shard status."""
        return StatusObject(
            status="waiting",
            message=f"Waiting to add {shard} to config-server.",
            short_message="Waiting to add shard.",
        )

    @staticmethod
    def draining_shard(shard: str) -> StatusObject:
        """Returns draining shard status based on shard."""
        return StatusObject(
            status="maintenance",
            message=f"Draining shard {shard}...",
            short_message="Draining shard...",
            running="async",
        )

    @staticmethod
    def unreachable_shards(unreachable_shards: list[str]) -> StatusObject:
        """Returns unreachable shard status based on list."""
        msg = (
            f"Shards: {unreachable_shards[0]} is unreachable."
            if len(unreachable_shards) == 1
            else f"Shards: {', '.join(unreachable_shards)} are unreachable."
        )
        return StatusObject(
            status="blocked",
            message=msg,
            short_message="Unreachable shards.",
            action="Check logs for more information.",
        )

    @staticmethod
    def waiting_for_shard_upgrade(
        current_charms_version: str, local_identifier: str
    ) -> StatusObject:
        """Returns waiting for shard upgrade status."""
        return StatusObject(
            status="waiting",
            message=f"Waiting for shards to upgrade/downgrade to revision {current_charms_version}{local_identifier}.",
        )


class ShardStatuses(Enum):
    """Shard statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    SHARD_DRAINED = StatusObject(
        status="active", message="Shard drained from cluster, ready for removal."
    )

    ADDING_TO_CLUSTER = StatusObject(status="maintenance", message="Adding shard to config-server")
    SYNCING_PASSWORDS = StatusObject(
        status="waiting", message="Waiting for passwords to be synced across the cluster..."
    )
    SHARD_NOT_AWARE = StatusObject(status="waiting", message="Shard is not yet shard aware.")

    MISSING_PEER_TLS_REL = StatusObject(
        status="blocked",
        message="Peer TLS must be enabled in shard, since it is enabled in the related config-server.",
        short_message="Shard requires peer TLS to be enabled.",
        check="Relation validation failed.",
        action="Align the peer TLS configuration in all the cluster components: add the peer-certificates relation to the shard.",
    )
    INVALID_PEER_TLS_REL = StatusObject(
        status="blocked",
        message="Peer TLS must be disabled in shard, since it is disabled in the related config-server.",
        short_message="Invalid peer-certificates relation.",
        check="Relation validation failed.",
        action="Align the peer TLS configuration in all the cluster components: remove the peer-certificates relation from the shard.",
    )
    MISSING_CLIENT_TLS_REL = StatusObject(
        status="blocked",
        message="Client TLS must be enabled in shard, since it is enabled in the related config-server.",
        short_message="Shard requires client TLS to be enabled.",
        check="Relation validation failed.",
        action="Align the client TLS configuration in all the cluster components: add the client-certificates relation to the shard.",
    )
    INVALID_CLIENT_TLS_REL = StatusObject(
        status="blocked",
        message="Client TLS must be disabled in shard, since it is disabled in the related config-server.",
        short_message="Invalid client-certificates relation.",
        check="Relation validation failed.",
        action="Align the client TLS configuration in all the cluster components: remove the client-certificates relation from the shard.",
    )
    PEER_CA_MISMATCH = StatusObject(
        status="blocked",
        message="Shard internal CA and Config-Server internal CA don't match.",
        short_message="Peer CA mismatch.",
        check="Relation validation failed.",
        action="Verify the peer-certificates relations. Use the same CA for all cluster components.",
    )
    CLIENT_CA_MISMATCH = StatusObject(
        status="blocked",
        message="Shard client CA and Config-Server client CA don't match.",
        short_message="Client CA mismatch.",
        check="Relation validation failed.",
        action="Verify the client-certificates relations. Use the same CA for all cluster components.",
    )
    MISSING_CONF_SERVER_REL = StatusObject(
        status="blocked",
        message="Missing relation to config-server.",
        check="Relation validation failed.",
        action="Add the sharding relation (shards interface) to the shard.",
    )

    # RUNNING status:
    DRAINING_SHARD = StatusObject(
        status="maintenance", message="Draining shard from cluster...", running="blocking"
    )
    FAILED_TO_DRAIN = StatusObject(
        status="blocked", message="Failed to drain shard from cluster.", running="blocking"
    )
    WAITING_TO_REMOVE = StatusObject(
        status="waiting", message="Waiting for config-server to remove shard.", running="blocking"
    )

    @staticmethod
    def shard_needs_upgrade(
        current_charms_version: str,
        local_identifier: str,
        config_server_revision: str,
        remote_local_identifier: str,
    ) -> StatusObject:
        """Returns needs shard upgrade status."""
        return StatusObject(
            status="blocked",
            short_message="Charm revision mismatch.",
            message=f"Charm revision ({current_charms_version}{local_identifier}) is not up-to date with config-server ({config_server_revision}{remote_local_identifier}).",
        )

    @staticmethod
    def older_version_shard_needs_upgrade(
        current_charms_version: str,
        local_identifier: str,
    ) -> StatusObject:
        """Returns needs shard upgrade status."""
        return StatusObject(
            status="blocked",
            short_message="Charm revision mismatch.",
            message=f"Charm revision ({current_charms_version}{local_identifier}) is not up-to date with config-server.",
        )

    @classmethod
    def missing_tls(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.MISSING_PEER_TLS_REL.value
        return cls.MISSING_CLIENT_TLS_REL.value

    @classmethod
    def invalid_tls(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.INVALID_PEER_TLS_REL.value
        return cls.INVALID_CLIENT_TLS_REL.value

    @classmethod
    def incompatible_ca(cls, internal: bool) -> StatusObject:
        """Correct status."""
        if internal:
            return cls.PEER_CA_MISMATCH.value
        return cls.CLIENT_CA_MISMATCH.value


class MongodStatuses(Enum):
    """MongoD statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    PRIMARY = StatusObject(status="active", message="Primary.")
    SECONDARY = StatusObject(status="active", message="")

    ADDING_MEMBER = StatusObject(status="maintenance", message="Adding member...")
    REMOVING_MEMBER = StatusObject(status="maintenance", message="Removing member...")
    SYNCING_MEMBER = StatusObject(status="maintenance", message="Syncing member...")
    NOT_READY = StatusObject(status="waiting", message="Mongod is not ready.")
    WAITING_REPL_SET_INIT = StatusObject(
        status="waiting", message="Waiting for replica set initialisation..."
    )
    WAITING_RECONFIG = StatusObject(
        status="waiting", message="Waiting for replica set reconfiguration..."
    )
    WAITING_ELECTION = StatusObject(status="waiting", message="Waiting for primary re-election...")
    WAITING_RECONNECTION = StatusObject(
        status="maintenance", message="Waiting for reconnection to mongo..."
    )
    WAITING_CREDENTIALS = StatusObject(status="waiting", message="Waiting for mongo credentials...")

    @staticmethod
    def replset_status(status: str):
        """When we have an unexpected replica set status."""
        return StatusObject(
            status="blocked",
            message=status,
            short_message="Unexpected error found in replica set.",
            action="Check logs for more information.",
        )


class UpgradeStatuses(Enum):
    """Upgrade statuses."""

    ACTIVE_IDLE = StatusObject(status="active", message="")
    HEALTH_CHECK_FAILED = StatusObject(
        status="maintenance",
        message="MongoDB is not running after upgrade",
        action="check logs for extra information.",
        approved_critical_component=True,
    )
    CLUSTER_CHECK_FAILED = StatusObject(
        status="maintenance",
        message="Cluster is not healthy after upgrade",
        action="check logs for extra information.",
        approved_critical_component=True,
    )


class AuthStatuses(Enum):
    """Statuses shared by the mutually exclusive LDAP and OIDC integrations."""

    LDAP_OAUTH_CONFLICT = StatusObject(
        status="blocked",
        message="Invalid auth setup: LDAP and OIDC are mutually exclusive.",
        action="Remove either the LDAP setup or the OIDC setup.",
    )


class OAuthStatuses(Enum):
    """OIDC integration statuses."""

    INVALID_OAUTH_REL_ON_SHARD = StatusObject(
        status="blocked",
        message="Cannot integrate OIDC with shard.",
        action="Remove the oauth and the oauth-certificate-transfer relation from shard.",
    )
    MISSING_OAUTH_RELATION = StatusObject(
        status="blocked",
        message="Missing oauth relation.",
        action="Add the oauth relation to the charm.",
    )
    INVALID_DISCOVERY = StatusObject(
        status="blocked",
        message="Invalid OIDC discovery metadata in the oauth relation.",
        short_message="Invalid OIDC discovery metadata.",
        action="Check the logs and verify the oauth relation.",
    )
    ISSUER_TLS_ERROR = StatusObject(
        status="blocked",
        message="Cannot verify the OAuth issuer's TLS certificate.",
        short_message="Invalid OAuth issuer TLS certificate.",
        action="Provide the issuer CA through oauth-certificate-transfer.",
    )
    ISSUER_UNREACHABLE = StatusObject(
        status="waiting",  # TODO: why waiting?
        message="Cannot reach the OAuth issuer.",
    )
    WAITING_FOR_OAUTH_DATA = StatusObject(
        status="waiting",
        message="Waiting for OIDC data from the oauth relation.",
    )
    ACTIVE_IDLE = StatusObject(
        status="active",
        message="",
    )


class LdapStatuses(Enum):
    """Ldap Statuses."""

    INVALID_LDAP_USER_MAPPING = StatusObject(
        status="blocked",
        message="Invalid LdapUserToDnMapping, please update your config.",
    )
    INVALID_LDAP_QUERY_TEMPLATE = StatusObject(
        status="blocked",
        message="Invalid LDAP Query template, please update your config",
    )
    CONFIGURING_LDAP = StatusObject(
        status="maintenance", message="Configuring LDAP", running="blocking"
    )
    INVALID_LDAP_REL_ON_SHARD = StatusObject(
        status="blocked",
        message="Cannot integrate LDAP with shard.",
    )
    TLS_REQUIRED = StatusObject(
        status="blocked",
        message="TLS is mandatory for LDAP transport.",
    )
    LDAP_REQUIRED = StatusObject(
        status="blocked",
        message="GLauth TLS is integrated but LDAP is not.",
    )
    LDAP_SERVERS_MISMATCH = StatusObject(
        status="blocked",
        message="mongos and config-server not integrated with the same ldap server.",
    )
    WAITING_FOR_DATA = StatusObject(
        status="waiting",
        message="Waiting for both LDAP data and Glauth certificates.",
    )
    WAITING_FOR_CERTS = StatusObject(
        status="waiting",
        message="Waiting for Glauth certificates.",
    )
    WAITING_FOR_LDAP_DATA = StatusObject(
        status="waiting",
        message="Missing LDAP data from Glauth.",
    )
    MISSING_BASE_DN = StatusObject(
        status="blocked",
        message="Missing base DN for LDAP.",
    )
    MISSING_CERT_CHAIN = StatusObject(
        status="blocked",
        message="Missing chain for LDAP.",
    )
    MISSING_LDAPS_URLS = StatusObject(
        status="blocked",
        message="Missing LDAPS URLs for LDAP.",
    )
    LDAPS_NOT_ENABLED = StatusObject(
        status="blocked",
        message="LDAPS not enabled on LDAP application.",
    )
    UNABLE_TO_BIND = StatusObject(
        status="blocked",
        message="Could not bind with ldap",
    )
    ACTIVE_IDLE = StatusObject(
        status="active",
        message="",
    )

    @staticmethod
    def on_error_status(err: Exception):
        """On error."""
        return StatusObject(status="blocked", message=f"{err}")


class PasswordManagementStatuses(Enum):
    """Password management statuses."""

    PASSWORD_ON_SHARD = StatusObject(
        status="blocked",
        message="Invalid system-users config. Shards do not manage passwords.",
        short_message="Invalid system-users config.",
        action="Remove the system-users config from shard.",
        check="Configuration validation failure.",
    )
    SECRET_NOT_GRANTED = StatusObject(
        status="blocked",
        message="Secret in system-users not granted.",
        action="Check logs and verify permissions of the secret in the system-users config.",
        check="Password update failure.",
    )
    SECRET_NOT_FOUND = StatusObject(
        status="blocked",
        message="Secret in system-users not found.",
        action="Check logs and verify the existence of the secret in the system-users config.",
        check="Password update failure.",
    )
    INVALID_SYSTEM_USERS = StatusObject(
        status="blocked",
        message="Invalid secret in system-users config.",
        action="Check logs and verify the content of the secret in the system-users config.",
        check="Password update failure.",
    )
    PASSWORD_UPDATE_FAILED = StatusObject(
        status="maintenance",
        message="Failed to update user passwords.",
        action="Check logs.",
    )


class VaultStatuses(Enum):
    """Vault statuses for encryption at rest."""

    INVALID_CONFIG = StatusObject(
        status="blocked",
        message="The enable-encryption-at-rest config option is invalid.",
        short_message="Wrong enable-encryption-at-rest config.",
        check="Config validation failed.",
        action="Revert config option enable-encryption-at-rest value.",
        approved_critical_component=True,
    )
    VAULT_INTEGRATED = StatusObject(
        status="blocked",
        message="The vault-kv interface cannot be used with encryption at rest disabled.",
        short_message="Invalid vault-kv relation.",
        check="Encryption at rest is disabled.",
        action="Remove vault integration",
    )
    VAULT_NOT_INTEGRATED = StatusObject(
        status="blocked",
        message="Must be integrated with vault to enable encryption at rest.",
        short_message="Integrate with vault.",
        check="Missing vault relation.",
        action="Integrate with vault charm.",
        approved_critical_component=True,
    )
    MISSING_DATA = StatusObject(
        status="waiting",
        message="Still waiting data from vault.",
        check="Missing vault relation.",
    )
    VAULT_UNREACHABLE = StatusObject(
        status="blocked",
        message="Vault is unreachable.",
        check="Approle login failed.",
        action="Ensure vault is running and reachable.",
    )
    VAULT_AGENT_FAILED = StatusObject(
        status="blocked",
        message="Vault agent failed to start.",
        check="Vault agent is not running.",
        action="Check configuration of vault agent.",
    )
    ACTIVE = StatusObject(
        status="active",
        message="",
    )

    ### Running status
    VAULT_ROTATE_MASTER_KEY = StatusObject(
        status="maintenance",
        message="Master key rotation in progress.",
        running="blocking",
    )

#!/usr/bin/env python3
# Copyright 2024 Canonical Ltd.
# See LICENSE file for licensing details.

"""All general exceptions."""


class InvalidCharmKindError(Exception):
    """Raised when calling a function on the wrong charm kind."""


class DeployedWithoutTrustError(Exception):
    """Deployed without `juju deploy --trust` or `juju trust`.

    Needed to access Kubernetes StatefulSet.
    """

    def __init__(self, *, app_name: str):
        super().__init__(
            f"Run `juju trust {app_name} --scope=cluster` and `juju resolve` for each unit (or remove & re-deploy {app_name} with `--trust`)"
        )


class WorkloadExecError(Exception):
    """Raised when a workload fails to exec a command."""

    def __init__(
        self,
        cmd: str | list[str],
        return_code: int,
        stdout: str | None = None,
        stderr: str | None = None,
    ):
        super().__init__(self)
        self.cmd = cmd
        self.return_code = return_code
        self.stdout = stdout or ""
        self.stderr = stderr or ""

    def __str__(self) -> str:
        """Repr of error."""
        return f"cmd failed ({self.return_code}) - cmd={self.cmd}, stdout={self.stdout}, stderr={self.stderr}"


class AmbiguousConfigError(Exception):
    """Raised when the config could correspond to a mongod config or mongos config."""


class WorkloadServiceError(Exception):
    """Raised when a service fail to start/stop/restart."""


class WorkloadNotReadyError(Exception):
    """Raised when a service is not ready yet."""


class ResyncError(Exception):
    """Raised when pbm is resyncing configurations and is not ready to be used."""


class SetPBMConfigError(Exception):
    """Raised when pbm cannot configure a given option."""


class RestoreError(Exception):
    """Raised when restore backup operation is failed."""


class BackupError(Exception):
    """Raised when create backup operation is failed."""


class ListBackupError(Exception):
    """Raised when list backup operation is failed."""


class InvalidStorageRelationError(Exception):
    """Raised when storage relation is invalid."""


class InvalidStorageCredentialsError(Exception):
    """Raised when the backup storage credentials are invalid."""


class FailedToCreateBucketError(Exception):
    """Raised when bucket creation fails."""


class FailedToFindNodePortError(Exception):
    """Raised when NodePort cannot be found, but is excepted to be present."""


class FailedToFindServiceError(Exception):
    """Raised when service cannot be found, but is excepted to be present."""


class FailedToGetHostsError(Exception):
    """Raised when we fail to get the host."""


class SecretAlreadyExistsError(Exception):
    """Raised when we try to push a secret that already exists."""


class SetPasswordError(Exception):
    """Raised when setting the password failed for a reason."""


class ShardingMigrationError(Exception):
    """Raised when there is an attempt to change the role of a sharding component."""


class ContainerNotReadyError(Exception):
    """Raised when the container is not ready."""


class UpgradeInProgressError(Exception):
    """Raised when an upgrade is in progress."""


class MongoDBUpgradeError(Exception):
    """Raised when the snap upgrade fails."""


class OpenPortFailedError(Exception):
    """Raised when we fail to open ports."""


class InvalidPBMStatusError(Exception):
    """Raised when pbm status does not allow the action to be executed."""


class InvalidArgumentForActionError(Exception):
    """Raised when arguments for an action are invalid."""


class DatabaseRequestedHasNotRunYetError(Exception):
    """Raised when the database event has not run yet."""


class EntityError(Exception):
    """Base class for GROUP/USER entity request validation errors."""


class RoleNameConflictError(EntityError):
    """Raised when a GROUP entity's requested role name is reserved or already claimed."""


class RoleNameChangedError(EntityError):
    """Raised when a GROUP entity's requested name changes after the role was created."""


class InvalidEntityPermissionsError(EntityError):
    """Raised when a GROUP entity's `entity-permissions` field can't be parsed/applied."""


class InvalidEntityNameError(EntityError):
    """Raised when the requested GROUP entity's name can't be validated."""


class InvalidEntityRolesError(EntityError):
    """Raised when a GROUP entity's `extra-group-roles` contains an unrecognized value."""


class ShardAuthError(Exception):
    """Raised when a shard doesn't have the same auth as the config server."""

    def __init__(self, shard: str):
        self.shard = shard


class RemoveLastShardError(Exception):
    """Raised when there is an attempt to remove the last shard in the cluster."""


class NotEnoughSpaceError(Exception):
    """Raised when there isn't enough space to movePrimary."""


class ShardNotInClusterError(Exception):
    """Raised when shard is not present in cluster, but it is expected to be."""


class ShardNotPlannedForRemovalError(Exception):
    """Raised when it is expected that a shard is planned for removal, but it is not."""


class NotDrainedError(Exception):
    """Raised when a shard is still being drained."""


class BalancerNotEnabledError(Exception):
    """Raised when balancer process is not enabled."""


class WaitingForSecretsError(Exception):
    """Raised when we are still waiting for secrets."""


class WaitingForCertificatesError(Exception):
    """Raised when we are waiting for certificates."""


class FailedToUpdateCredentialsError(Exception):
    """Raised when we failed to update credentials."""


class DeferrableFailedHookChecksError(Exception):
    """Raised when we failed to pass hook checks and we should defer."""


class NonDeferrableFailedHookChecksError(Exception):
    """Raised when we failed to pass hook checks and we should skip."""


class RelationBrokenDuringScaleDownError(NonDeferrableFailedHookChecksError):
    """Raised when relation-broken is emitted because this unit is scaling down."""


class DeferrableError(Exception):
    """Raised for all deferrable errors."""


class MissingConfigServerError(Exception):
    """Raise when the mongos charm is missing config server integration."""


class EarlyRemovalOfConfigServerError(Exception):
    """Raised when we try to remove config server while it still has shards."""


class FailedToElectNewPrimaryError(Exception):
    """Raised when a new primary isn't elected after stepping down."""


class ClusterNotHealthyError(Exception):
    """Raised when the cluster is not healthy."""


class BalancerStillRunningError(Exception):
    """Raised when the balancer is still running after stopping it."""


class PeerRelationNotReadyError(Exception):
    """Upgrade peer relation not available (to this unit)."""


class FailedToMovePrimaryError(Exception):
    """Raised when attempt to move a primary fails."""


class ActionFailedError(Exception):
    """Raised when we failed an action."""


class WaitingForLdapDataError(DeferrableError):
    """Raised when the charm hasn't received data from ldap yet."""


class InvalidLdapWithShardError(NonDeferrableFailedHookChecksError):
    """Raised when LDAP is integrated with a shard."""


class LDAPSNotEnabledError(Exception):
    """Raised when the charm hasn't received ldaps urls."""


class InvalidLdapUserToDnMappingError(Exception):
    """Raised when the LdapUserToDnMapping is invalid."""


class InvalidLdapQueryTemplateError(Exception):
    """Raised when the LdapQueryTemplate and LdapUserToDnMapping combination is invalid."""


class UnableToBindError(Exception):
    """Raised when we're unable to bind with GLAuth."""


class InvalidLdapStateError(Exception):
    """Raised when mongos is unable to bind with GLAuth or it has the wrong server."""


class WaitingForLeaderError(Exception):
    """Raised when we haven't elected a leader yet but we need it."""


class MissingCredentialsError(Exception):
    """Raised when we haven't received credentials yet."""


class InvalidLdapHashError(DeferrableError):
    """Raised when the hash shared by config server is invalid."""


class InvalidPasswordError(Exception):
    """Raised when an invalid password is found in the system-users config secret."""


class InvalidConfigError(Exception):
    """Raised when a config value is invalid."""


class InvalidConfigRoleError(Exception):
    """Raised when the role is invalid."""


class WaitingForVaultError(DeferrableError):
    """Raised when we're waiting for vault."""


class LdapAndOauthConflictError(DeferrableError):
    """Raised when LDAP and OIDC are both configured, which is not allowed."""


class OauthProviderError(Exception):
    """Base error for OAuth provider validation failures."""


class OauthProviderDataMissingError(OauthProviderError):
    """Raised when OAuth provider information is incomplete."""


class OauthIssuerTLSError(OauthProviderError):
    """Raised when the issuer URL or certificate does not meet TLS requirements."""


class OauthInvalidDiscoveryError(OauthProviderError):
    """Raised when discovery metadata is invalid or inconsistent with provider data."""


class OauthIssuerUnreachableError(OauthProviderError):
    """Raised when the OIDC issuer is unreachable."""


class ImpossibleToRotateMasterKeyError(Exception):
    """Raised when it's impossible to rotate the master key."""


class ClusterTLSError(Exception):
    """Raised when an invalid TLS state is detected on the mongos side of the cluster."""


class MissingMongosTLSError(ClusterTLSError):
    """Raised when Mongos is missing it's TLS while Config Server has it."""


class InvalidMongosTLSError(ClusterTLSError):
    """Raised when Mongos has TLS while Config Server is missing it."""


class IncompatibleMongosTLSError(ClusterTLSError):
    """Raised when Mongos and Config Server have incompatible TLS CAs."""


class WaitingForACertError(ClusterTLSError):
    """Raised when Mongos is waiting for a certificate."""


class ClusterVersionMismatchError(DeferrableFailedHookChecksError):
    """Raised when there's a mismatch in cluster version."""

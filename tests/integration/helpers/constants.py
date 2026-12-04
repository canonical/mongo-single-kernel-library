#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

SMALL_K8S_STORAGE = {"data": "1G", "logs": "512M", "archive": "10M", "temp": "200M"}
MEDIUM_K8S_STORAGE = {"data": "2G", "logs": "2G", "archive": "10M", "temp": "200M"}
UNIT_IDS = [0, 1, 2]
MONGODB_SNAP_CONF_DIR = "/var/snap/charmed-mongodb/current/etc/mongod"
MONGODB_ROCK_CONF_DIR = "/etc/mongod"

MONGO_SHELL = "charmed-mongodb.mongosh"
MONGOD_PORT = 27017
MONGOS_PORT = 27018
MONGODB_EXPORTER_PORT = 9216
BASE = "ubuntu@24.04"
TIMEOUT = 15 * 60
DEPLOYMENT_TIMEOUT = 2000
CHARMED_BACKUP_USERNAME = "charmed-backup"
CHARMED_OPERATOR_USERNAME = "charmed-operator"
CHARMED_OPERATOR_PASSWORD = "operator-password"
CHARMED_LOGROTATE_USERNAME = "charmed-logrotate"
CHARMED_STATS_USERNAME = "charmed-stats"
INTERNAL_USER_PASSWORD_CONFIG = "system-users"


CONTINUOUS_WRITE_APPLICATION = "continuous-write"
CONTINUOUS_WRITE_APPLICATION_BIS = "continuous-write-bis"
READER_APPLICATION = "reader-application"
DATA_INTEGRATOR_APP_NAME = "data-integrator"

# Keep in sync with tests/integration/applications/continuous_write_charm/src/charm.py
DEFAULT_DATABASE_NAME = "continuous_writes_database"
DEFAULT_COLLECTION_NAME = "continuous_writes_collection"
DEFAULT_REPLICATION_COLL_NAME = "test_ubuntu_collection"

MEDIAN_REELECTION_TIME = 12

TEST_DOCUMENTS = """[
    {
        \"uid\": 123,
        \"label\": \"Lorem\",
        \"price\": 2.3,
        \"currency\": \"eur\",
        \"exp_date\": \"2022-12-12\"
    },
    {
        \"uid\": 3456,
        \"label\": \"Ipsum\",
        \"price\": 18,
        \"currency\": \"usd\",
        \"exp_date\": \"2023-01-13\"
    }
]"""


MONGOS_APP_NAME = "mongos"

SNAP_MONGOD_SERVICE = "snap.charmed-mongodb.mongod.service"
SNAP_MONGOS_SERVICE = "snap.charmed-mongodb.mongos.service"

TLS_CERTIFICATES_APP_NAME = "self-signed-certificates"
TLS_CERTIFICATES_CHANNEL = "1/stable"
TLS_CERTIFICATES_BASE = "ubuntu@24.04"
PEER_TLS_RELATION_NAME = "peer-certificates"
CLIENT_TLS_RELATION_NAME = "client-certificates"
DIFFERENT_CERTIFICATES_APP_NAME = "self-signed-certificates-separate"

# Sharding constants

SHARD_ONE_APP_NAME = "shard-one"
SHARD_TWO_APP_NAME = "shard-two"
SHARD_THREE_APP_NAME = "shard-three"
CONFIG_SERVER_APP_NAME = "config-server"
CONFIG_SERVER_TWO_APP_NAME = "config-server-two"
CLUSTER_APPS = [
    CONFIG_SERVER_APP_NAME,
    SHARD_ONE_APP_NAME,
    SHARD_TWO_APP_NAME,
    SHARD_THREE_APP_NAME,
]
CLUSTER_COMPONENTS = [CONFIG_SERVER_APP_NAME, SHARD_ONE_APP_NAME, SHARD_TWO_APP_NAME]
CONFIG_SERVER_REL_NAME = "config-server"
CLUSTER_REL_NAME = "cluster"
SHARD_APPS = [SHARD_ONE_APP_NAME, SHARD_TWO_APP_NAME]
MONGOS_CLUSTER_COMPONENTS = [CONFIG_SERVER_APP_NAME, SHARD_ONE_APP_NAME]

SHARD_DEFAULT_COLL_NAME = "test_collection"
SHARD_ONE_DB_NAME = "continuous_writes_database"
SHARD_ONE_COLL_NAME = "test_collection"
SHARD_TWO_DB_NAME = "new-db-2"
SHARD_TWO_COLL_NAME = "test_collection"

SHARD_REL_NAME = "sharding"
S3_APP_NAME = "s3-integrator"
S3_ENDPOINT = "s3-credentials"
GCS_APP_NAME = "gcs-integrator"
GCS_ENDPOINT = "gcs-credentials"

NEW_CLUSTER = "new-mongodb"

RELEASES = {
    "focal": {"release_name": "Focal Fossa", "version": 20.04, "LTS": True},
    "jammy": {"release_name": "Jammy Jelly", "version": 22.04, "LTS": False},
}
DB_PROCESS = "mongod"

REPLICATION_APP_NAME = "replication"
APPLICATION_APP_NAME = "application"
FIRST_DATABASE_RELATION_NAME = "first-database"
SECOND_DATABASE_RELATION_NAME = "second-database"

MONGOS_CLIENT_APPLICATION = "test-routing-application"
MONGOS_SOCKET = "%2Fvar%2Fsnap%2Fcharmed-mongodb%2Fcommon%2Fvar%2Fmongodb-27018.sock"
TEST_USER_NAME = "TestUserName1"
TEST_USER_PWD = "Test123"
TEST_DB_NAME = "my-test-db"
TEST_GROUP_ROLE_NAME = "testgrouprole"
PING_CMD = "db.runCommand({ping: 1})"
MONGOS_RELATION = "mongos_proxy"
CLIENT_RELATION = "mongodb"

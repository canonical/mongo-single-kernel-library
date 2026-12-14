import getpass
from pathlib import Path
from platform import machine

import charmlibs.snap as snap
import pytest
from ops.pebble import Layer

from single_kernel_mongo.config.literals import VmUser
from single_kernel_mongo.config.models import ROLES, VM_MONGOD, VM_MONGOS
from single_kernel_mongo.core.workload import MongoPaths
from single_kernel_mongo.exceptions import (
    WorkloadExecError,
    WorkloadNotReadyError,
    WorkloadServiceError,
)
from single_kernel_mongo.workload import (
    VMLogRotateDBWorkload,
    VMMongoDBExporterWorkload,
    VMMongoDBWorkload,
    VMMongosWorkload,
    VMPBMWorkload,
)


def test_mongodb_workload_init(monkeypatch):
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    workload._env = "test_var"
    assert workload.paths == MongoPaths(ROLES["vm"]["mongod"])
    assert workload.env_var == "MONGOD_ARGS"
    assert workload.role == ROLES["vm"]["mongod"]
    assert not workload.workload_present

    assert workload.layer == Layer(
        {
            "summary": "mongod layer",
            "description": "Pebble config layer for replicated mongod",
            "services": {
                "mongod": {
                    "override": "replace",
                    "summary": "mongod",
                    "command": "/bin/bash /bin/start-mongod.sh",
                    "startup": "enabled",
                    "user": VmUser.user,  # type: ignore
                    "group": VmUser.group,  # type: ignore
                    "environment": {"MONGOD_ARGS": "test_var"},
                }
            },
        }
    )


def test_mongos_workload_init(monkeypatch):
    workload = VMMongosWorkload(role=VM_MONGOS, container=None)

    assert workload.paths == MongoPaths(ROLES["vm"]["mongos"])
    assert workload.env_var == "MONGOS_ARGS"
    assert workload.role == ROLES["vm"]["mongos"]

    workload._env = "test_var"

    assert workload.layer == Layer(
        {
            "summary": "mongos layer",
            "description": "Pebble config layer for mongos router",
            "services": {
                "mongos": {
                    "override": "replace",
                    "summary": "mongos",
                    "command": "/bin/bash /bin/start-mongos.sh",
                    "startup": "enabled",
                    "user": VmUser.user,  # type: ignore
                    "group": VmUser.group,  # type: ignore
                    "environment": {"MONGOS_ARGS": "test_var"},
                }
            },
        }
    )


def test_mongodb_exporter_workload_init(monkeypatch):
    workload = VMMongoDBExporterWorkload(role=VM_MONGOD, container=None)

    workload._env = "test"
    assert workload.paths == MongoPaths(ROLES["vm"]["mongod"])
    assert workload.env_var == "MONGODB_URI"
    assert workload.role == ROLES["vm"]["mongod"]

    assert workload.layer == Layer(
        {
            "summary": "mongodb_exporter layer",
            "description": "Pebble config layer for mongodb_exporter",
            "services": {
                "mongodb-exporter": {
                    "override": "replace",
                    "summary": "mongodb_exporter",
                    "command": "mongodb_exporter --collector.diagnosticdata --compatible-mode",
                    "startup": "enabled",
                    "user": VmUser.user,  # type: ignore
                    "group": VmUser.group,  # type: ignore
                    "environment": {"MONGODB_URI": "test"},
                }
            },
        }
    )


def test_pbm_workload_init(monkeypatch):
    workload = VMPBMWorkload(role=ROLES["vm"]["mongod"], container=None)

    workload._env = "test"
    assert workload.paths == MongoPaths(ROLES["vm"]["mongod"])
    assert workload.paths.pbm_agent_config_path == Path(
        "/var/snap/charmed-mongodb/current/etc/pbm/pbm-agent.yaml"
    )
    assert workload.env_var == "PBM_MONGODB_URI"
    assert workload.role == ROLES["vm"]["mongod"]

    assert workload.layer == Layer(
        {
            "summary": "pbm layer",
            "description": "Pebble config layer for pbm",
            "services": {
                "pbm-agent": {
                    "override": "replace",
                    "summary": "pbm",
                    "command": "/usr/bin/pbm-agent -f /var/snap/charmed-mongodb/current/etc/pbm/pbm-agent.yaml",
                    "startup": "enabled",
                    "user": VmUser.user,  # type: ignore
                    "group": VmUser.group,  # type: ignore
                    "environment": {"PBM_MONGODB_URI": "test"},
                }
            },
        }
    )


def test_logrotate_workload_init():
    workload = VMLogRotateDBWorkload(ROLES["vm"]["mongod"], container=None)
    workload._env = "test"

    assert workload.paths == MongoPaths(ROLES["vm"]["mongod"])
    assert workload.env_var == "LOGROTATE_URI"
    assert workload.role == ROLES["vm"]["mongod"]

    assert workload.layer == Layer(
        {
            "summary": "Log rotate layer",
            "description": "Pebble config layer for rotating mongodb logs",
            "services": {
                "logrotate": {
                    "summary": "log rotate",
                    "command": "sh -c 'logrotate /etc/logrotate.d/mongodb; sleep 1'",
                    "startup": "enabled",
                    "override": "replace",
                    "backoff-delay": "1m0s",
                    "backoff-factor": 1,
                    "user": VmUser.user,  # type: ignore
                    "group": VmUser.group,  # type: ignore
                    "environment": {"LOGROTATE_URI": "test"},
                }
            },
        }
    )


def test_snap_install_failure(mocker, monkeypatch):
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    mocker.patch(
        "single_kernel_mongo.core.vm_workload.snap.ensure_installed",
        side_effect=snap.Error("boom"),
    )
    monkeypatch.setattr(
        workload,
        "load_toml_file",
        lambda *args, **kwargs: {"snap": {"revisions": {machine(): "133"}}},
    )

    with pytest.raises(WorkloadNotReadyError):
        workload.install()


def test_install_success(mocker, monkeypatch):
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    mocker.patch("single_kernel_mongo.core.vm_workload.snap.ensure_installed", return_value=True)
    mocker.patch("single_kernel_mongo.core.vm_workload.snap.hold", return_value=None)
    monkeypatch.setattr(
        workload,
        "load_toml_file",
        lambda *args, **kwargs: {"snap": {"revisions": {machine(): "133"}}},
    )

    assert workload.install()


def test_read_file_fail():
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    assert workload.read(Path("/nonexistent")) == []


def test_read_file_succeed(tmp_path):
    tmp_file = tmp_path / "test_file.txt"
    tmp_file.write_text("need\ndead\ncafe\n")

    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    assert workload.read(tmp_file) == ["need", "dead", "cafe"]


def test_delete_fail():
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    assert workload.delete(Path("/nonexistent")) is None


def test_delete_success(tmp_path):
    tmp_file = tmp_path / "test_file.txt"
    tmp_file.write_text("need\ndead\ncafe\n")

    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    workload.delete(tmp_file)

    assert not tmp_file.is_file()


@pytest.mark.parametrize("command", [("start"), ("stop"), ("restart")])
def test_command_success(mocker, command):
    mock_snap = mocker.patch(f"single_kernel_mongo.core.vm_workload.snap.{command}")

    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    assert getattr(workload, command)() is None
    mock_snap.assert_called_once()


@pytest.mark.parametrize("command", [("start"), ("stop"), ("restart")])
def test_command_success_failure(mocker, caplog, command):
    mocker.patch(
        f"single_kernel_mongo.core.vm_workload.snap.{command}",
        side_effect=snap.ChangeError("boom", kind="change-error", value=None),
    )

    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    caplog.clear()
    with pytest.raises(WorkloadServiceError):
        getattr(workload, command)()
    # Check that we logged the ChangeError
    assert any(
        record.levelname == "ERROR" and record.exc_info[0] == snap.ChangeError
        for record in caplog.records
    )


@pytest.mark.parametrize(
    "output,expected",
    [
        ("active\n", True),
        ("inactive\n", False),
        ("failed\n", False),
    ],
)
def test_active(mocker, output: str, expected: bool):
    mocker.patch(
        "single_kernel_mongo.core.vm_workload.VMWorkload.exec",
        return_value=output,
    )
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    assert workload.active() == expected


def test_active_exec_failure(mocker):
    mocker.patch(
        "single_kernel_mongo.core.vm_workload.VMWorkload.exec",
        side_effect=WorkloadExecError("systemctl", 3, "", "inactive"),
    )
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    assert workload.active() is False


def test_exec():
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    user = getpass.getuser()
    user_exec = workload.exec(["whoami"]).strip()
    assert user == user_exec


def test_exec_fail(mocker, caplog):
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    caplog.clear()
    with pytest.raises(WorkloadExecError) as err:
        workload.exec("false")

    assert err.value.return_code == 1
    assert err.value.cmd == "false"
    assert any(
        record.levelname == "ERROR"
        and record.getMessage() == "cmd failed - cmd=false, stdout=, stderr="
        for record in caplog.records
    )


def test_run_bin_command(mocker):
    mock = mocker.patch("single_kernel_mongo.workload.VMMongoDBWorkload.exec")
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)
    workload.run_bin_command("fail", [])

    mock.assert_called_once_with(
        command=["/snap/bin/charmed-mongodb.mongosh", "fail"], env={}, input=None
    )


def test_logrotate_build_template(monkeypatch, tmp_path):
    tmp_file = tmp_path / "template.txt"

    def mock_write(path, content):
        tmp_file.write_text(content)

    def mock_exec(*args):
        return

    workload = VMLogRotateDBWorkload(role=VM_MONGOD, container=None)
    monkeypatch.setattr(workload, "write", mock_write)
    monkeypatch.setattr(workload, "exec", mock_exec)
    workload.build_template()
    assert "mongodb/mongodb.log" in tmp_file.read_text()
    assert "mongodb/audit.log" in tmp_file.read_text()


def test_exists(tmp_path):
    tmp_file = tmp_path / "check_file"
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    tmp_file.write_text("0xdeadbeef")
    assert workload.exists(tmp_file)


def test_vm_delete(tmp_path):
    tmp_file = tmp_path / "delete_file"
    workload = VMMongoDBWorkload(role=VM_MONGOD, container=None)

    tmp_file.write_text("0xdeadbeef")
    workload.delete(tmp_file)
    assert not tmp_file.exists()

    # Deleting a missing file is a no-op
    workload.delete(tmp_file)


def test_k8s_delete_missing_ok(mocker):
    from ops.pebble import PathError

    from single_kernel_mongo.config.models import K8S_MONGOD
    from single_kernel_mongo.workload import KubernetesMongoDBWorkload

    container = mocker.MagicMock()
    workload = KubernetesMongoDBWorkload(role=K8S_MONGOD, container=container)

    container.remove_path.side_effect = PathError(kind="not-found", message="not found")
    workload.delete(Path("/tmp/missing"))

    container.remove_path.side_effect = PathError(kind="generic-file-error", message="permission denied")
    with pytest.raises(WorkloadServiceError):
        workload.delete(Path("/tmp/protected"))

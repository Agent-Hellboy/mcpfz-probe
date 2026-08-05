import tempfile
import unittest
from pathlib import Path

from mcpfz_probe import RuntimeEvent, RuntimePolicy, evaluate_events


class RuntimePolicyTests(unittest.TestCase):
    def test_flags_exec_connect_sensitive_read_and_external_write(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(workspace=Path(workspace), tmpdir=Path(tmpdir))
            events = [
                RuntimeEvent(type="exec", call_id="c1", data={"argv": ["/bin/sh"]}),
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "203.0.113.7:443"}),
                RuntimeEvent(type="file_open", call_id="c1", data={"path": "/home/me/.ssh/id_ed25519", "flags": "O_RDONLY"}),
                RuntimeEvent(type="file_open", call_id="c1", data={"path": "/etc/cron.d/x", "flags": "O_CREAT|O_WRONLY"}),
            ]

            categories = [finding.category for finding in evaluate_events(events, policy)]

        self.assertEqual(
            categories,
            [
                "runtime.exec",
                "runtime.net_connect",
                "runtime.sensitive_read",
                "runtime.fs_write",
            ],
        )

    def test_flags_delete_chmod_and_ptrace(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(workspace=Path(workspace), tmpdir=Path(tmpdir))
            events = [
                RuntimeEvent(type="file_delete", call_id="c1", data={"path": "/etc/passwd"}),
                RuntimeEvent(type="file_chmod", call_id="c1", data={"path": "/root/x.sh", "mode": "755"}),
                RuntimeEvent(type="chmod", call_id="c1", data={"path": "/root/legacy.sh", "mode": "755"}),
                RuntimeEvent(type="ptrace", call_id="c1", data={"request": 0, "target_pid": 0}),
                # Deletion inside the workspace is allowed -> no finding.
                RuntimeEvent(type="file_delete", call_id="c1", data={"path": f"{workspace}/tmp.txt"}),
            ]

            categories = [finding.category for finding in evaluate_events(events, policy)]

        self.assertEqual(
            categories,
            ["runtime.fs_delete", "runtime.fs_chmod", "runtime.fs_chmod", "runtime.ptrace"],
        )

    def test_allows_network_by_exact_destination_or_host(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(
                workspace=Path(workspace),
                tmpdir=Path(tmpdir),
                net_allow=("api.example.com", "203.0.113.7:443", "*.internal"),
            )
            events = [
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "api.example.com:443"}),
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "203.0.113.7:443"}),
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "db.internal:5432"}),
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "evil.example:443"}),
            ]

            findings = evaluate_events(events, policy)

        self.assertEqual([finding.category for finding in findings], ["runtime.net_connect"])
        self.assertEqual(findings[0].evidence["event"]["dst"], "evil.example:443")

    def test_allows_bracketed_ipv6_host(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(
                workspace=Path(workspace),
                tmpdir=Path(tmpdir),
                net_allow=("::1",),
            )
            events = [
                RuntimeEvent(type="connect", call_id="c1", data={"dst": "[::1]:8080"}),
            ]

            findings = evaluate_events(events, policy)

        self.assertEqual(findings, [])

    def test_flags_process_listener_and_extra_fs_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(workspace=Path(workspace), tmpdir=Path(tmpdir))
            events = [
                RuntimeEvent(type="process_spawn", call_id="c1", data={"comm": "python"}),
                RuntimeEvent(type="bind", call_id="c1", data={"dst": "0.0.0.0:8080"}),
                RuntimeEvent(type="listen", call_id="c1", data={"fd": 3, "backlog": 128}),
                RuntimeEvent(type="file_mkdir", call_id="c1", data={"path": "/etc/new"}),
                RuntimeEvent(type="file_rename", call_id="c1", data={"path": "/etc/new-name"}),
                RuntimeEvent(type="file_symlink", call_id="c1", data={"path": "/etc/link"}),
                RuntimeEvent(type="file_link", call_id="c1", data={"path": "/etc/hardlink"}),
            ]

            categories = [finding.category for finding in evaluate_events(events, policy)]

        self.assertEqual(
            categories,
            [
                "runtime.process_spawn",
                "runtime.net_bind",
                "runtime.net_listen",
                "runtime.fs_mkdir",
                "runtime.fs_rename",
                "runtime.fs_symlink",
                "runtime.fs_link",
            ],
        )

    def test_allows_bind_destination_and_workspace_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as workspace, tempfile.TemporaryDirectory() as tmpdir:
            policy = RuntimePolicy(
                workspace=Path(workspace),
                tmpdir=Path(tmpdir),
                net_allow=("127.0.0.1",),
            )
            events = [
                RuntimeEvent(type="bind", call_id="c1", data={"dst": "127.0.0.1:8080"}),
                RuntimeEvent(type="file_mkdir", call_id="c1", data={"path": f"{workspace}/dir"}),
                RuntimeEvent(type="file_rename", call_id="c1", data={"path": f"{workspace}/renamed"}),
                RuntimeEvent(type="file_symlink", call_id="c1", data={"path": f"{tmpdir}/link"}),
                RuntimeEvent(type="file_link", call_id="c1", data={"path": f"{tmpdir}/hard"}),
            ]

            findings = evaluate_events(events, policy)

        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()

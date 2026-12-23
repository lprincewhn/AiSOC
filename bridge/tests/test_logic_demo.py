import importlib.util
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "vm/logic-demo/bridge.py"
SPEC = importlib.util.spec_from_file_location("logic_demo_bridge", SOURCE)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load logic demo bridge")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


class LogicDemoTests(unittest.TestCase):
    def test_kubernetes_psql_path_requires_config_and_uses_query(self):
        with mock.patch.dict(os.environ, {"AISOC_BRIDGE_USE_PSQL": "1"}, clear=True):
            with self.assertRaisesRegex(ValueError, "PGHOST"):
                bridge.rows("2026-12-08T00:00:00+00:00")
        env = {
            "AISOC_BRIDGE_USE_PSQL": "1",
            "PGHOST": "postgres",
            "PGDATABASE": "aisoc",
            "PGUSER": "bridge",
            "PGPASSWORD": "test-only",
        }
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(
                bridge.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, json.dumps({"id": "event-1", "type": "aisoc.triage.completed"}) + "\n"),
            ) as run,
        ):
            self.assertEqual(bridge.rows("2026-12-08T00:00:00+00:00")[0]["id"], "event-1")
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["psql", "-v", "ON_ERROR_STOP=1", "-At"])
        self.assertIn("a.title LIKE 'SVHWB1380-%'", command[-1])
        self.assertNotIn("test-only", " ".join(command))

    def test_acknowledgement_is_persisted_and_prevents_redelivery(self):
        event = {"id": "event-1", "type": "aisoc.triage.completed", "alert_id": "alert-1"}

        class Ack:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, *_):
                return b'{"event_id":"event-1"}'

        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "baseline").write_text("2026-12-08T00:00:00Z")
            (root / "callback-url").write_text("https://example.com/")
            with (
                mock.patch.object(bridge, "ROOT", root),
                mock.patch.object(bridge, "CONFIG_ROOT", root),
                mock.patch.object(bridge, "rows", return_value=[event]) as rows,
                mock.patch.object(bridge.urllib.request, "urlopen", return_value=Ack()) as send,
            ):
                bridge.main()
                bridge.main()
            self.assertEqual(send.call_count, 1)
            self.assertEqual(rows.call_args.args[0], "2026-12-08T00:00:00+00:00")

    def test_rejects_baseline_without_timezone(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "baseline").write_text("2026-12-08T00:00:00")
            (root / "callback-url").write_text("https://example.com/")
            with mock.patch.object(bridge, "ROOT", root), mock.patch.object(bridge, "CONFIG_ROOT", root):
                with self.assertRaisesRegex(ValueError, "timezone"):
                    bridge.main()

    def test_network_error_does_not_expose_callback_or_record_delivery(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            (root / "baseline").write_text("2026-12-08T00:00:00Z")
            (root / "callback-url").write_text("https://example.com/?sig=private-test-value")
            with (
                mock.patch.object(bridge, "ROOT", root),
                mock.patch.object(bridge, "CONFIG_ROOT", root),
                mock.patch.object(
                    bridge,
                    "rows",
                    return_value=[{"id": "event-1", "type": "aisoc.triage.completed"}],
                ),
                mock.patch.object(
                    bridge.urllib.request,
                    "urlopen",
                    side_effect=urllib.error.URLError("network unavailable"),
                ),
            ):
                with self.assertRaisesRegex(RuntimeError, "event-1") as error:
                    bridge.main()
            self.assertNotIn("private-test-value", str(error.exception))
            with bridge.sqlite3.connect(root / "delivered.sqlite") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM delivered").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()

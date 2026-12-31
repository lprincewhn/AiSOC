import importlib.util
import json
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "sentinel.py"
SPEC = importlib.util.spec_from_file_location("sentinel_bridge", SOURCE)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load Sentinel bridge")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)

TENANT = "00000000-0000-0000-0000-000000000001"
ALERT = "11111111-1111-1111-1111-111111111111"
INCIDENT = "22222222-2222-2222-2222-222222222222"
RUN = "33333333-3333-3333-3333-333333333333"
CREDENTIAL = {
    "tenant": TENANT,
    "appId": "44444444-4444-4444-4444-444444444444",
    "password": "test-only",
    "subscriptionId": "55555555-5555-5555-5555-555555555555",
    "resourceGroup": "rg-test",
    "workspaceName": "law-test",
}
ROW = {
    "alert_id": ALERT,
    "incident_id": INCIDENT,
    "verdict_event": "event-1",
    "title": "Test Incident",
    "description": "synthetic",
    "severity": "low",
    "verdict": "needs_review",
}


class SentinelBridgeTests(unittest.TestCase):
    def test_five_concurrent_launches_and_durable_backlog_with_real_http(self):
        rows = [{**ROW, "alert_id": str(uuid.uuid4()), "incident_id": str(uuid.uuid4())} for _ in range(7)]
        barrier = threading.Barrier(5)
        launches = []
        completed = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, body):
                payload = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                launches.append(self.path)
                if len(launches) <= 5:
                    barrier.wait(timeout=10)
                self.respond({"run_id": str(uuid.uuid4())})

            def do_GET(self):
                self.respond(
                    {
                        "status": "completed" if completed else "running",
                        "responder": {"dry_run": True, "risk_level": "low", "recommended_actions": ["review"]},
                    }
                )

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                (root / "token").write_text("test-token")
                with (
                    mock.patch.dict(
                        os.environ,
                        {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp, "AISOC_BRIDGE_CONCURRENCY": "5"},
                    ),
                    mock.patch.object(bridge, "config", return_value=(TENANT, f"http://127.0.0.1:{server.server_port}", CREDENTIAL)),
                    mock.patch.object(bridge, "candidates", side_effect=[rows, [], [], [], []]),
                    mock.patch.object(bridge, "sentinel_token", return_value="token"),
                    mock.patch.object(bridge, "read_incident", return_value={"properties": {}}),
                    mock.patch.object(bridge, "write_comment"),
                    mock.patch.object(bridge, "write_labels"),
                ):
                    bridge.main()
                    self.assertEqual(len(launches), 5)
                    bridge.main()
                    self.assertEqual(len(launches), 5)
                    completed = True
                    bridge.main()
                    bridge.main()
                    self.assertEqual(len(launches), 7)
                    bridge.main()
                with sqlite3.connect(root / "sentinel.sqlite") as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM runs WHERE response_delivered=1").fetchone()[0], 7)
                    self.assertEqual(db.execute("SELECT count(*) FROM queued").fetchone()[0], 0)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_loop_polls_each_minute_and_prunes_only_daily(self):
        with (
            mock.patch.object(bridge, "main", side_effect=[None, RuntimeError("temporary failure"), None, KeyboardInterrupt]) as poll,
            mock.patch.object(bridge.time, "monotonic", side_effect=[0, 0, 0, 60, 60, 86400, 86400, 86460]),
            mock.patch.object(bridge.time, "sleep") as sleep,
        ):
            with self.assertRaises(KeyboardInterrupt):
                bridge.run_loop()
        self.assertEqual([c.kwargs["cleanup"] for c in poll.call_args_list], [True, False, True, False])
        self.assertEqual([c.args for c in sleep.call_args_list], [(60,), (60,), (60,)])

    def test_loop_retries_failed_daily_cleanup_without_overlapping_slow_poll(self):
        with (
            mock.patch.object(bridge, "main", side_effect=[RuntimeError("database unavailable"), None, KeyboardInterrupt]) as poll,
            mock.patch.object(bridge.time, "monotonic", side_effect=[0, 0, 90, 90, 91, 151]),
            mock.patch.object(bridge.time, "sleep") as sleep,
        ):
            with self.assertRaises(KeyboardInterrupt):
                bridge.run_loop()
        self.assertEqual([call.kwargs["cleanup"] for call in poll.call_args_list], [True, True, False])
        self.assertEqual([call.args for call in sleep.call_args_list], [(0,), (59,)])

    def test_config_is_not_tied_to_test_subscription_or_managed_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "sentinel.json").write_text(json.dumps(CREDENTIAL))
            (root / "token").write_text("test-token")
            env = {
                "AISOC_SENTINEL_TENANT_ID": TENANT,
                "AISOC_AGENTS_URL": "http://agents.internal:8084",
                "AISOC_SENTINEL_CREDENTIAL_FILE": str(root / "sentinel.json"),
                "AISOC_AGENTS_TOKEN_FILE": str(root / "token"),
                "AISOC_BRIDGE_STATE_DIR": tmp,
                "PGHOST": "db.internal",
                "PGDATABASE": "aisoc",
                "PGUSER": "reader",
                "PGPASSWORD": "test-only",
            }
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(bridge.config()[2]["workspaceName"], "law-test")
                with (
                    mock.patch.object(bridge, "candidates", return_value=[ROW]),
                    mock.patch.object(bridge, "sentinel_token", return_value="token"),
                    mock.patch.object(bridge, "read_incident", return_value={"properties": {"title": "Test Incident"}}),
                    mock.patch.object(bridge, "write_labels") as write,
                    mock.patch.object(bridge, "write_comment") as comment,
                    mock.patch.object(
                        bridge,
                        "http_json",
                        side_effect=[
                            {"run_id": RUN},
                            {
                                "status": "completed",
                                "responder": {
                                    "dry_run": True,
                                    "risk_level": "high",
                                    "containment_steps": ["isolate"],
                                    "recommended_actions": [{"action": "review"}],
                                },
                            },
                        ],
                    ) as request,
                ):
                    bridge.main()
                    bridge.main()
                    bridge.main()
                self.assertEqual(request.call_count, 2)
                self.assertEqual(request.call_args_list[0].args[0], "POST")
                self.assertIn("AiSOC-Investigation-Containment", write.call_args.args[-1])
                self.assertIn("AiSOC-Triage-Verdict-needs_review", write.call_args.args[-1])
                self.assertEqual(comment.call_count, 1)
                with sqlite3.connect(root / "sentinel.sqlite") as db:
                    self.assertEqual(db.execute("SELECT run_id, delivered, response_delivered FROM runs").fetchone(), (RUN, 1, 1))

    def test_unknown_launch_does_not_trigger_second_investigation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            env = {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}
            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[ROW]),
                mock.patch.object(bridge, "sentinel_token", return_value="token"),
                mock.patch.object(bridge, "read_incident", return_value={"properties": {}}),
                mock.patch.object(bridge, "http_json", side_effect=RuntimeError("request timed out")) as request,
            ):
                with self.assertRaisesRegex(RuntimeError, "timed out"):
                    bridge.main()
                with self.assertRaisesRegex(RuntimeError, "outcome unknown"):
                    bridge.main()
            self.assertEqual(request.call_count, 1)

    def test_other_workspace_incident_is_not_launched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            env = {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}
            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[ROW]),
                mock.patch.object(bridge, "sentinel_token", return_value="token"),
                mock.patch.object(bridge, "read_incident", side_effect=bridge.RequestError("GET", 404)) as read,
                mock.patch.object(bridge, "http_json") as request,
            ):
                bridge.main()
                bridge.main()
            request.assert_not_called()
            self.assertEqual(read.call_count, 1)
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM runs").fetchone()[0], 0)

    def test_recent_alerts_and_existing_incomplete_runs_are_queried(self):
        with mock.patch.object(bridge, "query", return_value=[]) as query:
            bridge.candidates(TENANT, [ALERT])
        sql = query.call_args.args[0]
        self.assertIn("a.created_at >= NOW() - INTERVAL '5 minutes'", sql)
        self.assertIn("a.created_at <= NOW()", sql)
        self.assertIn(f"'{ALERT}'::uuid", sql)
        self.assertIn("a.tenant_id=", sql)
        with self.assertRaises(ValueError):
            bridge.candidates(TENANT, ["' OR true --"])

    def test_comment_failure_prevents_labels_and_retries_existing_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            env = {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}
            events = []

            def comment(*args):
                events.append("comment")
                if events.count("comment") == 1:
                    raise RuntimeError("comment unavailable")

            def labels(*args):
                events.append("labels")

            with (
                mock.patch.dict(os.environ, env),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[ROW]) as candidates,
                mock.patch.object(bridge, "sentinel_token", return_value="token"),
                mock.patch.object(bridge, "read_incident", return_value={"properties": {}}),
                mock.patch.object(bridge, "write_comment", side_effect=comment),
                mock.patch.object(bridge, "write_labels", side_effect=labels),
                mock.patch.object(
                    bridge,
                    "http_json",
                    side_effect=[
                        {"run_id": RUN},
                        {"status": "completed", "responder": {"dry_run": True, "risk_level": "low", "recommended_actions": ["review"]}},
                        {"status": "completed", "responder": {"dry_run": True, "risk_level": "low", "recommended_actions": ["review"]}},
                    ],
                ) as request,
            ):
                bridge.main()
                with self.assertRaisesRegex(RuntimeError, "comment unavailable"):
                    bridge.main()
                self.assertEqual(events, ["comment"])
                with sqlite3.connect(root / "sentinel.sqlite") as db:
                    self.assertEqual(db.execute("SELECT response_delivered FROM runs").fetchone()[0], 0)
                bridge.main()
            self.assertEqual(events, ["comment", "comment", "labels"])
            self.assertEqual([call.args[0] for call in request.call_args_list], ["POST", "GET", "GET"])
            self.assertEqual(candidates.call_args.args[1], [ALERT])

    def test_prunes_only_runs_fully_delivered_over_seven_days_ago(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                db.execute(
                    "CREATE TABLE runs (alert_id TEXT PRIMARY KEY, verdict_event TEXT NOT NULL,"
                    " incident_id TEXT NOT NULL, title TEXT NOT NULL, run_id TEXT NOT NULL,"
                    " delivered INTEGER NOT NULL, response_delivered INTEGER NOT NULL, delivered_at TEXT)"
                )
                db.executemany(
                    "INSERT INTO runs VALUES (?, 'event-1', ?, 'Test Incident', ?, ?, ?, ?)",
                    [
                        ("old-done", INCIDENT, RUN, 1, 1, "2020-01-01 00:00:00"),
                        ("recent-done", INCIDENT, RUN, 1, 1, "2099-01-01 00:00:00"),
                        ("old-incomplete", INCIDENT, RUN, 1, 0, "2020-01-01 00:00:00"),
                        ("old-unconfirmed", INCIDENT, RUN, 0, 1, "2020-01-01 00:00:00"),
                    ],
                )
            with (
                mock.patch.dict(os.environ, {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[]),
            ):
                bridge.main(cleanup=False)
                with sqlite3.connect(root / "sentinel.sqlite") as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM runs").fetchone()[0], 4)
                bridge.main()
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                self.assertEqual(
                    {row[0] for row in db.execute("SELECT alert_id FROM runs")},
                    {"recent-done", "old-incomplete", "old-unconfirmed"},
                )
                self.assertEqual(
                    db.execute("SELECT delivered_at FROM runs WHERE alert_id='old-incomplete'").fetchone()[0], "2020-01-01 00:00:00"
                )

    def test_label_failure_leaves_comment_and_retries_without_relaunch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                db.execute(
                    "CREATE TABLE runs (alert_id TEXT PRIMARY KEY, verdict_event TEXT NOT NULL,"
                    " incident_id TEXT NOT NULL, title TEXT NOT NULL, run_id TEXT NOT NULL,"
                    " delivered INTEGER NOT NULL, response_delivered INTEGER NOT NULL)"
                )
                db.execute("INSERT INTO runs VALUES (?, 'event-1', ?, ?, ?, 0, 0)", (ALERT, INCIDENT, ROW["title"], RUN))
            events = []

            def comment(*args):
                events.append("comment")

            def labels(*args):
                events.append("labels")
                if events.count("labels") == 1:
                    raise RuntimeError("label unavailable")

            with (
                mock.patch.dict(os.environ, {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[ROW]),
                mock.patch.object(bridge, "sentinel_token", return_value="token"),
                mock.patch.object(bridge, "read_incident", return_value={"properties": {}}),
                mock.patch.object(bridge, "write_comment", side_effect=comment),
                mock.patch.object(bridge, "write_labels", side_effect=labels),
                mock.patch.object(
                    bridge,
                    "http_json",
                    return_value={
                        "status": "completed",
                        "responder": {"dry_run": True, "risk_level": "low", "recommended_actions": ["review"]},
                    },
                ) as request,
            ):
                with self.assertRaisesRegex(RuntimeError, "label unavailable"):
                    bridge.main()
                with sqlite3.connect(root / "sentinel.sqlite") as db:
                    self.assertEqual(db.execute("SELECT delivered, response_delivered FROM runs").fetchone(), (0, 0))
                bridge.main()
            self.assertEqual(events, ["comment", "labels", "comment", "labels"])
            self.assertEqual([call.args[0] for call in request.call_args_list], ["GET", "GET"])
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                self.assertEqual(db.execute("SELECT delivered, response_delivered FROM runs").fetchone(), (1, 1))

    def test_only_confirmed_dry_run_yields_bounded_labels(self):
        with self.assertRaisesRegex(ValueError, "not completed"):
            bridge.labels_for({"status": "failed", "responder": {"risk_level": "high"}})
        with self.assertRaisesRegex(ValueError, "no dry-run"):
            bridge.labels_for({"status": "completed", "responder": {"risk_level": "high"}})
        with self.assertRaisesRegex(ValueError, "no proposed actions"):
            bridge.labels_for(
                {
                    "status": "completed",
                    "responder": {
                        "risk_level": "high",
                        "dry_run": True,
                        "recommended_actions": [],
                    },
                }
            )
        labels = bridge.labels_for(
            {
                "status": "completed",
                "responder": {
                    "risk_level": "low",
                    "dry_run": True,
                    "recommended_actions": [{"text": "private data"}],
                },
            }
        )
        self.assertEqual(
            labels,
            {
                "AiSOC-Investigation-Completed",
                "AiSOC-Investigation-Risk-Low",
                "AiSOC-Investigation-Actions-Proposed",
            },
        )

    def test_write_preserves_incident_and_requires_readback(self):
        incident = {
            "name": INCIDENT,
            "etag": '"etag-1"',
            "properties": {
                "title": ROW["title"],
                "description": "keep",
                "severity": "High",
                "status": "New",
                "labels": [{"labelName": "user-label"}],
            },
        }
        after = {
            **incident,
            "properties": {
                **incident["properties"],
                "labels": [
                    {"labelName": "user-label"},
                    {"labelName": "AiSOC-Investigation-Completed"},
                ],
            },
        }
        with mock.patch.object(bridge, "read_incident", side_effect=[incident, after]), mock.patch.object(bridge, "http_json") as put:
            bridge.write_labels(ROW, CREDENTIAL, "token", {"AiSOC-Investigation-Completed"})
        self.assertEqual(put.call_args.kwargs["headers"]["If-Match"], '"etag-1"')
        self.assertEqual(put.call_args.kwargs["body"]["properties"]["status"], "New")
        self.assertEqual(put.call_args.kwargs["body"]["properties"]["labels"][0], {"labelName": "user-label"})

    def test_comment_has_bounded_proposals_and_reuses_existing_id(self):
        run = {
            "responder": {
                "recommended_actions": [{"priority": 1, "action": " Review the host ", "rationale": "not posted"}],
                "containment_steps": ["Isolate host"],
                "eradication_steps": ["Remove artefact"],
                "recovery_steps": ["Restore backup"],
            }
        }
        expected = bridge.response_comment(run, ROW, RUN)
        self.assertIn("- Review the host", expected)
        self.assertIn("- Restore backup", expected)
        self.assertNotIn("not posted", expected)
        with mock.patch.object(
            bridge, "http_json", side_effect=[bridge.RequestError("GET", 404), {}, {"properties": {"message": expected}}]
        ) as http:
            bridge.write_comment(ROW, CREDENTIAL, "token", run, RUN)
        self.assertEqual([call.args[0] for call in http.call_args_list], ["GET", "PUT", "GET"])
        self.assertEqual(http.call_args_list[1].kwargs["body"], {"properties": {"message": expected}})
        self.assertEqual(http.call_args_list[0].args[1], http.call_args_list[2].args[1])
        with mock.patch.object(bridge, "http_json", return_value={"properties": {"message": expected}}) as http:
            bridge.write_comment(ROW, CREDENTIAL, "token", run, RUN)
        http.assert_called_once()
        with mock.patch.object(bridge, "http_json", return_value={"properties": {"message": "different"}}):
            with self.assertRaisesRegex(RuntimeError, "collision"):
                bridge.write_comment(ROW, CREDENTIAL, "token", run, RUN)

    def test_unrecognized_verdict_or_invalid_recommendation_fails_before_delivery(self):
        with self.assertRaisesRegex(ValueError, "unexpected triage verdict"):
            bridge.verdict_label({**ROW, "verdict": "approved"})
        with self.assertRaisesRegex(ValueError, "invalid response recommendation"):
            bridge.response_comment({"responder": {"recommended_actions": [{"action": ""}]}}, ROW, RUN)
        long_plan = {"responder": {"recommended_actions": [{"action": "a" * 500}]}}
        self.assertIn("- " + "a" * 400, bridge.response_comment(long_plan, ROW, RUN))
        self.assertNotIn("a" * 401, bridge.response_comment(long_plan, ROW, RUN))

    def test_existing_delivered_row_is_upgraded_without_relaunch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "token").write_text("test-token")
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                db.execute(
                    "CREATE TABLE runs (alert_id TEXT PRIMARY KEY, verdict_event TEXT NOT NULL,"
                    " incident_id TEXT NOT NULL, title TEXT NOT NULL, run_id TEXT NOT NULL, delivered INTEGER NOT NULL)"
                )
                db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, 1)", (ALERT, "event-1", INCIDENT, ROW["title"], RUN))
            with (
                mock.patch.dict(os.environ, {"AISOC_AGENTS_TOKEN_FILE": str(root / "token"), "AISOC_BRIDGE_STATE_DIR": tmp}),
                mock.patch.object(bridge, "config", return_value=(TENANT, "http://agents", CREDENTIAL)),
                mock.patch.object(bridge, "candidates", return_value=[ROW]),
                mock.patch.object(bridge, "sentinel_token", return_value="token"),
                mock.patch.object(bridge, "read_incident", return_value={"properties": {}}),
                mock.patch.object(bridge, "write_labels") as labels,
                mock.patch.object(bridge, "write_comment") as comment,
                mock.patch.object(
                    bridge,
                    "http_json",
                    return_value={
                        "status": "completed",
                        "responder": {
                            "dry_run": True,
                            "risk_level": "low",
                            "recommended_actions": [{"action": "review"}],
                        },
                    },
                ) as http,
            ):
                bridge.main()
                bridge.main()
            self.assertEqual(http.call_count, 1)
            self.assertEqual(http.call_args.args[0], "GET")
            self.assertEqual(labels.call_count, 1)
            self.assertEqual(comment.call_count, 1)
            with sqlite3.connect(root / "sentinel.sqlite") as db:
                self.assertEqual(db.execute("SELECT delivered, response_delivered FROM runs").fetchone(), (1, 1))
                self.assertIsNotNone(db.execute("SELECT delivered_at FROM runs").fetchone()[0])


if __name__ == "__main__":
    unittest.main()

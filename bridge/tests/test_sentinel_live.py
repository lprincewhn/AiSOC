"""Opt-in verification against an explicitly selected synthetic Sentinel Incident."""

import importlib.util
import json
import os
import pathlib
import unittest
import uuid

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "sentinel.py"
SPEC = importlib.util.spec_from_file_location("sentinel_live_bridge", SOURCE)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load Sentinel bridge")
bridge = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bridge)


@unittest.skipUnless(
    os.environ.get("AISOC_SENTINEL_VERIFY_CREDENTIAL_FILE")
    and os.environ.get("AISOC_SENTINEL_VERIFY_INCIDENT_ID")
    and os.environ.get("AISOC_SENTINEL_VERIFY_EXPECTED_TITLE"),
    "live Sentinel verification requires an explicit credential, Incident ID and title",
)
class LiveSentinelTests(unittest.TestCase):
    def setUp(self):
        self.cred = json.loads(pathlib.Path(os.environ["AISOC_SENTINEL_VERIFY_CREDENTIAL_FILE"]).read_text())
        self.incident_id = str(uuid.UUID(os.environ["AISOC_SENTINEL_VERIFY_INCIDENT_ID"]))
        self.title = os.environ["AISOC_SENTINEL_VERIFY_EXPECTED_TITLE"]
        if not self.title.startswith("SVHWB-") or "test" not in self.title.lower():
            self.fail("live verification is restricted to an explicitly named synthetic test Incident")
        self.row = {"incident_id": self.incident_id, "title": self.title}
        self.token = bridge.sentinel_token(self.cred)

    def test_read_incident_with_configured_service_principal(self):
        incident = bridge.read_incident(self.row, self.cred, self.token)
        self.assertEqual(incident["properties"]["title"], self.title)
        self.assertEqual(incident["name"].lower(), self.incident_id)

    @unittest.skipUnless(
        os.environ.get("AISOC_SENTINEL_VERIFY_WRITE") == "1",
        "label write requires explicit opt-in and workspace-scoped write authorization",
    )
    def test_write_label_and_confirm_readback(self):
        before = bridge.read_incident(self.row, self.cred, self.token)
        if before["properties"]["status"] != "New":
            self.fail("test Incident must still be New")
        label = "AiSOC-Investigation-LiveCheck"
        bridge.write_labels(self.row, self.cred, self.token, {label})
        after = bridge.read_incident(self.row, self.cred, self.token)
        self.assertIn(label, {item["labelName"] for item in after["properties"].get("labels") or []})
        for field in ("title", "description", "status", "severity", "owner", "classification"):
            self.assertEqual(before["properties"].get(field), after["properties"].get(field))
        self.assertTrue(
            {item["labelName"] for item in before["properties"].get("labels") or []}
            <= {item["labelName"] for item in after["properties"].get("labels") or []}
        )


if __name__ == "__main__":
    unittest.main()

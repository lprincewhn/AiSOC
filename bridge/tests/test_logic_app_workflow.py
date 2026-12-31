import json
import pathlib
import unittest


WORKFLOW = pathlib.Path(__file__).resolve().parents[1] / "logic-app" / "workflow.json"


class FeishuWorkflowTests(unittest.TestCase):
    def test_feishu_notification_reads_only_sentinel_incident_and_comment(self):
        definition = json.loads(WORKFLOW.read_text())
        self.assertEqual(definition["parameters"]["webhookType"]["allowedValues"], ["feishu"])
        self.assertNotIn("aisocApiKey", definition["parameters"])
        self.assertNotIn("aisocApiBaseUrl", definition["parameters"])
        actions = definition["actions"]["Forward_eligible_verdict"]["actions"]
        self.assertNotIn("Resolve_AiSOC_alert", definition["actions"])
        self.assertNotIn("Read_alert_detail", actions)
        comments = actions["Read_incident_comments"]
        self.assertIn("triggerBody()?['object']?['id']", comments["inputs"]["uri"])
        self.assertIn("/comments?api-version=", comments["inputs"]["uri"])
        self.assertEqual(comments["inputs"]["authentication"]["type"], "ManagedServiceIdentity")
        self.assertIn("AiSOC deep investigation proposed response", actions["Investigation_comments"]["inputs"]["where"])
        guard = actions["Verify_investigation_comment"]
        self.assertIn("equals(length(body('Investigation_comments')), 1)", guard["expression"])
        self.assertIn("nextLink", guard["expression"])
        self.assertEqual(guard["else"]["actions"]["Fail_missing_investigation"]["inputs"]["runStatus"], "Failed")

        message = actions["Format_feishu_message"]["inputs"]
        for field in ("title", "description"):
            self.assertIn(f"body('Read_current_incident')?['properties']?['{field}']", message)
        self.assertIn("first(body('Investigation_comments'))?['properties']?['message']", message)
        self.assertIn("first(body('Eligible_verdict_labels'))", message)
        self.assertNotIn("Read_alert_detail", message)

        webhook = actions["Post_webhook"]
        self.assertEqual(webhook["inputs"]["body"], {"msg_type": "text", "content": {"text": "@outputs('Format_feishu_message')"}})
        self.assertEqual(webhook["runtimeConfiguration"]["secureData"]["properties"], ["inputs"])
        check = actions["Verify_Feishu_ack"]
        self.assertEqual(check["expression"], "@equals(body('Post_webhook')?['code'], 0)")
        self.assertEqual(check["else"]["actions"]["Fail_Feishu_rejection"]["inputs"]["runStatus"], "Failed")


if __name__ == "__main__":
    unittest.main()

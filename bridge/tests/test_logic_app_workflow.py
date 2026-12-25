import json
import pathlib
import unittest


WORKFLOW = pathlib.Path(__file__).resolve().parents[1] / "logic-app" / "workflow.json"


class FeishuWorkflowTests(unittest.TestCase):
    def test_feishu_notification_uses_alert_fields_and_checks_business_ack(self):
        definition = json.loads(WORKFLOW.read_text())
        self.assertEqual(definition["parameters"]["webhookType"]["allowedValues"], ["feishu"])
        actions = definition["actions"]["Forward_eligible_verdict"]["actions"]
        detail = actions["Read_alert_detail"]
        self.assertIn("body('Resolve_AiSOC_alert')?['id']", detail["inputs"]["uri"])
        self.assertEqual(detail["runtimeConfiguration"]["secureData"]["properties"], ["inputs", "outputs"])

        message = actions["Format_feishu_message"]["inputs"]
        for field in ("title", "description", "affected_hosts", "affected_ips", "ai_score", "ai_summary"):
            self.assertIn(f"body('Read_alert_detail')?['{field}']", message)
        self.assertIn("body('Format_recommendations')", message)
        self.assertIn("first(body('Eligible_verdict_labels'))", message)
        self.assertEqual(actions["Format_recommendations"]["runtimeConfiguration"]["secureData"]["properties"], ["inputs", "outputs"])

        webhook = actions["Post_webhook"]
        self.assertEqual(webhook["inputs"]["body"], {"msg_type": "text", "content": {"text": "@outputs('Format_feishu_message')"}})
        self.assertEqual(webhook["runtimeConfiguration"]["secureData"]["properties"], ["inputs"])
        check = actions["Verify_Feishu_ack"]
        self.assertEqual(check["expression"], "@equals(body('Post_webhook')?['code'], 0)")
        self.assertEqual(check["else"]["actions"]["Fail_Feishu_rejection"]["inputs"]["runStatus"], "Failed")


if __name__ == "__main__":
    unittest.main()

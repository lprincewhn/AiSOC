# Optional Sentinel classification playbook

`sentinel-triage.bicep` provisions a **disabled** Consumption Logic App and a
**disabled** Sentinel automation rule in the same resource group as an existing
Sentinel workspace. `workflow.json` is the playbook definition. This does not
modify the suspended investigation bridge in `bridge/k8s/sentinel.yaml` or any
running Azure resource.

The connection ID and webhook URL may be left at their empty
defaults for an initial **disabled** deployment. Empty values are not usable:
create/authorize the named connection and set the webhook parameter
before enabling either resource. `deployAutomationRule` defaults to `false`;
create its **disabled** rule only after granting the verified Sentinel service
principal Automation Contributor on the playbook's resource group, by
deploying with `deployAutomationRule=true`. Never enable an unconfigured playbook.

Once explicitly enabled, Sentinel's incident-updated rule invokes the incident
trigger. The playbook rejects incidents outside the configured workspace and
reads the current Incident through Azure Resource Manager (rather than trusting
a potentially stale trigger snapshot). It forwards only incidents carrying exactly one of
`AiSOC-Triage-Verdict-needs_review` and
`AiSOC-Triage-Verdict-true_positive` to the configured webhook, with a stable
`Idempotency-Key` based on incident ID and label. `webhookType` is a Logic App
workflow parameter (the Consumption equivalent of an environment setting);
only `feishu` is supported. The message uses the Feishu custom bot's
`msg_type=text` / `content.text` envelope. Its title and detection explanation
come from the current Sentinel Incident; the verdict is the Sentinel label.
The dry-run response plan comes from the unique Bridge-authored Sentinel
Incident comment whose message starts with
`AiSOC deep investigation proposed response`. Missing, ambiguous, or paginated
comment results fail the run rather than sending incomplete or mismatched
advice. The workflow never contacts the AiSOC API. Host/IP, confidence and AI
summary are marked unavailable because the Incident does not carry those
verified values. The advice is truncated to 2,500 characters; inspect the
full Sentinel comment for the complete plan. It does **not** derive the
sample's HIDS-specific explanations, file hashes or actions. The outgoing
notification can contain sensitive alert details:
authorize its audience before enabling the rule.

This replaces the earlier combined workflow: **Closed Incident classification
is no longer synced to AiSOC**. Keep status changes in a separately authorized
integration if needed. The automation rule matches **label additions only**.
An unrelated label addition to an incident already carrying a forwarding
label can deliver it again; the receiver **must** deduplicate the stable `Idempotency-Key` and
handle at-least-once delivery. More than one eligible label fails closed:
remove stale verdict labels before retrying. The playbook never modifies
Sentinel, changes AiSOC status or executes response actions.

The webhook action hides its URL and request, but exposes its HTTP response in
the Logic App run history so operators can inspect the receiver's business
status as well as the HTTP status. Configure only a receiver whose response
contains no secrets or sensitive data: the **entire response** is visible to
anyone with access to that run history. To hide it again, add `outputs` to
`Post_webhook.runtimeConfiguration.secureData.properties` and redeploy. HTTP
success does not confirm a downstream chat message was delivered. A Feishu
response with `code != 0` or no `code` fails the run; check the receiver's own
delivery record to establish group delivery. Feishu does not guarantee
deduplication from the `Idempotency-Key` header, so a repeated Sentinel update
may post another message.

To prepare a deployment, supply the existing Sentinel connector connection
resource ID, Microsoft Entra tenant ID, workspace name and the authorized
HTTPS webhook URL as a **secure parameter**.
Do not put the webhook URL in source control, CLI arguments, or
logs. The connector identity and the playbook's system-assigned identity each
need Sentinel Reader on that workspace; the
Sentinel service identity needs Automation Contributor on the playbook resource
group to run the rule. Keep the API private or restrict its ingress to the
playbook; authorize the webhook receiver for the limited incident metadata and
assess Logic App execution and HTTP delivery costs before enabling either
resource. Verify a synthetic Incident and a negative case in the intended
workspace. Enable the playbook first and the automation rule second; disable
the rule first when stopping. No deployment or webhook delivery is performed
by this repository change.

The published 2016 workflow JSON schema does not list
`ManagedServiceIdentity` for HTTP authentication, although current Azure
Logic Apps documentation supports it. Bicep compilation does not replace
validation in a disabled Azure deployment with a synthetic Incident before
enabling the rule.

To supply missing configuration, keep an ARM parameter file **outside the
repository**, readable only by its owner (`chmod 600`), with the following
shape. Use real HTTPS endpoints and an AiSOC key scoped to the target tenant:

```json
{
  "workspaceName": { "value": "YOUR_SENTINEL_WORKSPACE" },
  "sentinelTenantId": { "value": "YOUR_ENTRA_TENANT_UUID" },
  "webhookUrl": { "value": "YOUR_HTTPS_FEISHU_CUSTOM_BOT_URL" },
  "webhookType": { "value": "feishu" }
}
```

With an authenticated Azure CLI and authorization on the target resource
group, deploy the updated parameters without putting secrets on the command
line:

```bash
az deployment group create --subscription YOUR_SUBSCRIPTION_UUID \
  --resource-group YOUR_RESOURCE_GROUP \
  --name aisoc-sentinel-triage-config \
  --template-file bridge/logic-app/sentinel-triage.bicep \
  --parameters @/private/path/triage.parameters.json
```

Only after verifying the Azure Security Insights service principal object ID
in that Entra tenant and granting it `Microsoft Sentinel Automation
Contributor` on the playbook's resource group should the operator add
`"deployAutomationRule": {"value": true}` to that file and deploy again.
Re-deploying the same template is idempotent but sets the workflow back to
`Disabled`; enable the workflow and rule only after an authorized synthetic
end-to-end check. A key in a local parameter file is still plaintext on that
machine; remove it after configuring a more durable approved secret store.

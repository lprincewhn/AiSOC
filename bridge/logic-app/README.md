# Optional Sentinel classification playbook

`sentinel-triage.bicep` provisions a **disabled** Consumption Logic App and a
**disabled** Sentinel automation rule in the same resource group as an existing
Sentinel workspace. `workflow.json` is the playbook definition. This does not
modify the suspended investigation bridge in `bridge/k8s/sentinel.yaml` or any
running Azure resource.

Once explicitly enabled, Sentinel's incident-updated rule invokes the incident
trigger. The playbook rejects incidents outside the configured workspace, reads
the current Incident through Azure Resource Manager (rather than trusting a
potentially stale trigger snapshot), and
uses `GET /api/v1/alerts/by-sentinel-incident/{incident_id}` to find **exactly
one** alert in the API key's tenant with `connector_type=microsoft_sentinel` and
matching `external_id`. Missing or ambiguous mappings fail the run, rather than
updating another alert. It forwards only incidents carrying exactly one of
`AiSOC-Triage-Verdict-needs_review` and
`AiSOC-Triage-Verdict-true_positive` to the configured webhook, with a stable
`Idempotency-Key` based on incident ID and label. It sends only the incident
ID, AiSOC alert ID, verdict, title, and severity; never the incident's raw
event or the investigation response plan.

For a **Closed** Incident, the official Sentinel `classification` (not its
AiSOC verdict label) determines the AiSOC alert **status**:

| Sentinel classification | AiSOC status |
| --- | --- |
| `TruePositive`, `BenignPositive` | `resolved` |
| `FalsePositive` | `false_positive` |
| `Undetermined` | `closed` |

Unknown or missing classifications on Closed incidents fail the run. If the
alert already has the desired status, the playbook skips the PATCH. An open
incident's classification does not change AiSOC status. This does **not**
record analyst feedback or change the alert disposition: the
`POST /feedback/alert-override` endpoint teaches the model an analyst verdict
and must not be called on the basis of an automated Sentinel classification.

Sentinel automation rules cannot select *only* changes to `classification` or
identify *which* label was just added. Consequently the rule receives **all
incident updates**, not only classification or verdict changes. An unrelated
update to an incident already carrying a forwarding label can deliver it
again; the receiver **must** deduplicate the stable `Idempotency-Key` and
handle at-least-once delivery. More than one eligible label fails closed:
remove stale verdict labels before retrying. Reopening a Sentinel incident
does not reopen a previously closed AiSOC alert. The playbook never modifies
Sentinel or executes response actions.

To prepare a deployment, supply the existing Sentinel connector connection
resource ID, Microsoft Entra tenant ID, workspace name, HTTPS AiSOC API base
URL, an AiSOC API key scoped to the intended tenant with `alerts:read` and
`alerts:write`, and the authorized HTTPS webhook URL as **secure parameters**.
Do not put either secret in parameter files, source control, CLI arguments, or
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

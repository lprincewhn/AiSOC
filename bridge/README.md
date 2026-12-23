# Site-local bridge sources

`vm/` archives the Python scripts and systemd units from the AiSOC test VM.
Only `aisoc-logic-demo.timer` was active at capture. The other scripts belong
to completed synthetic Sentinel demonstrations; their write deadlines have
passed. Do not enable them as Kubernetes jobs or rerun `replay-loader.py`:
its `prepare` mode deletes live alerts. The private `source_ids.json`, event
exports, SQLite state, passwords, and Logic App callback URL are **not** in
this repository.

`k8s/logic-demo.yaml` runs only the outcome-to-Logic-App bridge. It is an
optional, **not production-ready** replacement for the active VM timer; do
not run both against the same tenant. The VM defaults still use `docker exec`
and `/etc/aisoc/logic-demo`. Kubernetes instead uses `psql` and a persistent
SQLite state directory; both paths execute the same query and delivery code.
The job reads the default synthetic tenant only, after the configured
baseline, and emits only `SVHWB1380-` outcomes.

Before applying the manifest:

1. Build and publish the image from the repository root with
   `docker build -f bridge/Dockerfile -t <your-image> .`; replace
   `REPLACE_WITH_BRIDGE_IMAGE` with the published immutable image reference.
2. In the target namespace, provision a Secret named
   `aisoc-logic-bridge-config` with file keys `baseline` (an ISO 8601
   timestamp) and `callback-url` (the HTTPS callback). Provision a second
   Secret named `aisoc-logic-bridge-postgres` with keys `PGHOST`,
   `PGDATABASE`, `PGUSER`, `PGPASSWORD`, and optionally `PGPORT` and
   `PGSSLMODE`. Use a read-only Postgres account and require TLS where
   supported. Never commit either Secret or put their values in CLI arguments
   or logs.
3. Provide a StorageClass for the 1 GiB ReadWriteOnce PVC. Migrate the VM's
   `delivered.sqlite` to that volume (and verify its file permissions) before
   disabling the VM timer and starting this CronJob; without that state the
   bridge can resend historical events. Verify the cluster can reach the
   database and the Logic App callback without exposing Postgres publicly.
4. Disable the VM timer, then apply the manifest and inspect the first job's
   logs and acknowledgement. There is no automatic cutover or deployment in
   this repository.

Kubernetes schedules this job every minute (the VM timer runs every 30
seconds). The SQLite ledger records acknowledged deliveries, but a crash
between acknowledgement and recording can cause a duplicate. The Logic App
demo has no durable receiver-side deduplication; this is at-least-once
delivery, not production exactly-once processing.

## Opt-in Sentinel investigation bridge

`sentinel.py`, `Sentinel.Dockerfile`, and `k8s/sentinel.yaml` are a **separate,
suspended** CronJob, not a replacement for the expired SVHWB-1442 replay
scripts. It selects completed first-triage verdicts for Sentinel incidents
within the configured AiSOC tenant, without a fixed manifest, event count,
deadline, workspace, or VM identity. The configured tenant is an authorization
boundary, not a removable sample filter. One alert per invocation is processed:
after checking that the Incident ID and title exist in the configured workspace,
the bridge starts a deep investigation through the authenticated Agents API;
on a later tick it checks the run and writes only bounded category/risk labels
derived from the dry-run responder plan. It never puts suggestion prose or
alert contents into Sentinel labels, changes Incident status, or executes a
response action. A run without proposed actions (including a fallback plan
after the model fails) is left for manual review, not labeled as successful.
Full recommendations remain in AiSOC's investigation result.

Build from the repository root with
`docker build -f bridge/Sentinel.Dockerfile -t <your-image> .`, publish an
immutable digest, and replace the placeholders in `k8s/sentinel.yaml`. Before
**unsuspending** the CronJob, provision in the target namespace:

- Secret `aisoc-sentinel-bridge-credentials`, with file keys `sentinel.json`
  (`tenant`, `appId`, `password`, `subscriptionId`, `resourceGroup`,
  `workspaceName`) and `agents-token` (the Agents service token). The named
  Sentinel service principal must have write permission scoped to the target
  workspace; a Reader grant is insufficient. Do not commit the credential
  file or expose its contents in arguments or logs.
- Secret `aisoc-sentinel-bridge-postgres` with `PGHOST`, `PGDATABASE`, `PGUSER`,
  `PGPASSWORD`, and optional `PGPORT`/`PGSSLMODE`; the database user needs
  read-only access to alerts and investigation ledger tables. Restrict database
  and Agents network access to the cluster. Set the AiSOC tenant UUID and
  internal Agents URL in the manifest; use TLS if traffic crosses a trust
  boundary.
- A persistent ReadWriteOnce volume for `sentinel.sqlite`. Back up this
  volume. Do not delete it on redeploy: it records launches before a request
    is sent, to avoid launching twice if the network fails ambiguously. Use a
    separate volume per tenant/workspace; the script refuses a mismatched scope.

This is **not** automatically deployed. Verify the workspace, permissions,
tenant, model data policy, cost and a synthetic Incident before enabling it.
The Agents investigation status/results endpoint is process-local; the
bridge must reach the same stable Agents process through a run, or a restart
may make a run unreadable. In that case (and after any ambiguous launch)
the bridge fails closed: reconcile the run in AiSOC's ledger and state volume
manually instead of resetting its SQLite row or launching another investigation.
Likewise, a failed investigation blocks its row for review, not silent retries.
Incidents returning 404 in the configured workspace are recorded as absent and
not retried on later ticks; if one is subsequently created there, reconcile its
entry in the `absent` table before processing it.

### Live Sentinel label verification

`python3 -m unittest bridge.tests.test_sentinel_live -v` is **opt-in**. Set
`AISOC_SENTINEL_VERIFY_CREDENTIAL_FILE` to a private JSON credential file,
`AISOC_SENTINEL_VERIFY_INCIDENT_ID` to one dedicated synthetic test Incident
UUID, and `AISOC_SENTINEL_VERIFY_EXPECTED_TITLE` to its exact title (beginning
with `SVHWB-` and containing `test`). With these inputs it first confirms a
real GET using the configured service principal. The write check remains
**skipped** unless `AISOC_SENTINEL_VERIFY_WRITE=1` is explicitly set after
granting workspace-scoped Sentinel write permission. It runs the actual
`write_labels` path, then GETs the Incident again to check the label and that
the title, status, severity, owner, and existing labels stayed unchanged.
It leaves `AiSOC-Investigation-LiveCheck` on that test Incident as evidence;
no real alert, production Incident or other workspace should be selected.
Passing the read check alone does **not** verify write authorization.

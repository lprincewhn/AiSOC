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

`sentinel.py`, `Sentinel.Dockerfile`, and `k8s/sentinel.yaml` define a **separate,
opt-in** bridge, not a replacement for the expired SVHWB-1442 replay scripts.
The image runs a single polling process: it checks once immediately and then
every minute, without a Kubernetes CronJob. It selects completed first-triage
verdicts for Sentinel incidents created within the last five minutes in the
configured AiSOC tenant. Existing
incomplete runs in SQLite remain eligible after that window so investigations
can finish and partial deliveries can be retried; historical alerts with no
recorded run are not backfilled. There is no fixed manifest, event count,
workspace, or VM identity. The configured tenant is an authorization
boundary, not a removable sample filter. One alert per invocation is processed:
after checking that the Incident ID and title exist in the configured workspace,
the bridge starts a deep investigation through the authenticated Agents API;
on a later tick it checks the run, writes and verifies a Sentinel Incident
comment containing proposed actions and containment/eradication/recovery steps
from the dry-run response plan. The comment is written before the first triage
verdict `AiSOC-Triage-Verdict-<verdict>` and bounded category/risk labels.
These separate Sentinel requests are not atomic; a failed label update leaves
the comment in place, and the next run verifies/reuses its stable ID before
retrying the labels. The comment identifies the AiSOC alert and investigation
run, explicitly requires human review, and limits each section to 10 steps of 400 characters each;
the full plan remains in AiSOC. No alert body is copied to the comment or
labels. The bridge does not change Sentinel's official classification/status
or execute a response action. A run without proposed actions (including a
fallback plan after the model fails) is left for manual review, not marked as
delivered. Only send recommendations to a workspace authorized to receive
the investigation's potentially sensitive proposal text.

Build from the repository root with
`docker build -f bridge/Sentinel.Dockerfile -t <your-image> .`, publish an
immutable digest, and replace the placeholders in `k8s/sentinel.yaml`. The
Deployment starts with **zero replicas**. Its PVC uses the existing
`svhwb1768-disk` StorageClass; change that field when deploying to a cluster
with a different class. Before scaling to one, provision in the target namespace:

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
    The bridge upgrades older `runs` tables in place and backfills delivered
    incidents without starting a second investigation. On startup and then
    once per 24 hours, it removes only fully delivered run records older than
    seven days since delivery; it does not delete the SQLite file, the
    `absent` table, or incomplete/ambiguous launches. A failed poll logs an
    error and retries on the next tick; a poll taking longer than a minute
    never overlaps itself. Legacy completed rows without a delivery
    timestamp begin their seven-day retention period on first upgrade.
    Incident comments use stable IDs and are verified on retries; a conflicting
    comment fails closed.

This is **not** automatically deployed. A previous suspended
`aisoc-sentinel-bridge` CronJob may still exist in the namespace: applying a
Deployment of the same name does not remove it. Before scaling the Deployment
from zero to **exactly one** replica, verify the old CronJob remains suspended,
back up and inspect its SQLite PVC, and retire the CronJob after cutover to
prevent concurrent writers. Never run two instances against the same state
volume. Verify the workspace, permissions, tenant, model data policy, cost and
a synthetic Incident before enabling it.
The Agents investigation status/results endpoint is process-local; the
bridge must reach the same stable Agents process through a run, or a restart
may make a run unreadable. In that case (and after any ambiguous launch)
the bridge fails closed: reconcile the run in AiSOC's ledger and state volume
manually instead of resetting its SQLite row or launching another investigation.
Likewise, a failed investigation blocks its row for review, not silent retries.
Incidents returning 404 in the configured workspace are recorded as absent and
not retried on later ticks; if one is subsequently created there, reconcile its
entry in the `absent` table before processing it.

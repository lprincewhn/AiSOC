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

#!/usr/bin/env python3
"""Site-local, allowlisted synthetic AiSOC verdict -> Sentinel marker."""

import base64
import datetime as dt
import json
import pathlib
import re
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path("/etc/aisoc/sentinel-demo/svhwb1442-replay")
MANIFEST = ROOT / "source_ids.json"
NAMESPACE = uuid.UUID("732ae9d5-3cc3-4865-b89f-917cfb93e48b")
PREFIX = "SVHWB1442-REPLAY-"
TITLE_RE = re.compile(r"^SVHWB1442-REPLAY-([0-9a-f-]{36}) ")
LABEL = "AiSOC-SVHWB1442-Replay-Triaged"
TENANT = "00000000-0000-0000-0000-000000000001"
ARM = (
    "https://management.azure.com/subscriptions/10564893-ecc3-4a6d-b505-53bcbe89dd8e/"
    "resourceGroups/rg-svhwb1223-sentinel-sea/providers/Microsoft.OperationalInsights/"
    "workspaces/law-svhwb1223-hids-sea/providers/Microsoft.SecurityInsights/incidents/"
)
API = "?api-version=2024-03-01"
VERDICTS = {
    "benign",
    "likely_benign",
    "false_positive",
    "true_positive",
    "likely_true_positive",
    "needs_review",
    "benign_true_positive",
    "escalate",
}
PER_TICK = 100
DEADLINE = dt.datetime(2026, 12, 17, 6, 0, tzinfo=dt.UTC)


def ledger_rows():
    sql = """
    SELECT row_to_json(x)::text FROM (
      SELECT a.id::text AS alert_id, a.title, a.external_id AS incident_id,
             a.status AS alert_status, a.tenant_id::text AS tenant_id,
             r.id::text AS run_id, r.status AS run_status,
             e.id::text AS event_id, e.payload->>'verdict' AS verdict,
             COALESCE((SELECT sum(c.measured_call_count) FROM aisoc_run_costs c
                       WHERE c.run_id=r.id::text AND c.tenant_id=r.tenant_id::text),0) AS calls
      FROM alerts a
      JOIN investigation_runs r ON r.case_id=a.id::text AND r.tenant_id=a.tenant_id
      JOIN investigation_events e ON e.run_id=r.id AND e.tenant_id=r.tenant_id
      WHERE a.connector_type='microsoft_sentinel'
        AND a.title LIKE 'SVHWB1442-REPLAY-%'
        AND e.kind='triage_verdict' AND r.status='completed'
        AND a.tenant_id='00000000-0000-0000-0000-000000000001'
      ORDER BY e.created_at, e.id
    ) x
    """
    result = subprocess.run(
        [
            "docker",
            "exec",
            "aisoc-postgres",
            "sh",
            "-c",
            'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "$1"',
            "sh",
            sql,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def token():
    request = urllib.request.Request(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F",
        headers={"Metadata": "true"},
    )
    with urllib.request.urlopen(request, timeout=15) as result:
        value = json.load(result)["access_token"]
    payload = value.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("oid") != "2ebcfc48-9bc8-4573-9bf1-44660417a18f" or claims.get("tid") != "16b3c013-d300-468d-ac64-7eda0820b6d3":
        raise RuntimeError("IMDS token identity mismatch")
    return value


def arm(method, url, access_token, payload=None, etag=None):
    headers = {"Authorization": "Bearer " + access_token}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if etag is not None:
        headers["If-Match"] = etag
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Sentinel {method} failed HTTP {error.code}") from error


def check(row, allowed):
    match = TITLE_RE.match(row["title"])
    if not match:
        return False
    original = match.group(1)
    expected_incident = str(uuid.uuid5(NAMESPACE, original))
    if original not in allowed or row["incident_id"] != expected_incident:
        raise RuntimeError("source allowlist or incident mapping mismatch")
    if row["tenant_id"] != TENANT or row["run_status"] != "completed" or row["alert_status"] != "triaged" or row["verdict"] not in VERDICTS:
        raise RuntimeError("tenant, status, or verdict invariant failed")
    return True


def deliver(row, access_token):
    url = ARM + row["incident_id"]
    incident = arm("GET", url + API, access_token)
    props = incident["properties"]
    if incident["name"].lower() != row["incident_id"] or props["title"].rstrip() != row["title"] or props["status"] != "New":
        raise RuntimeError("Sentinel incident ID/title/status invariant failed")
    labels = props.get("labels") or []
    if not any(item.get("labelName") == LABEL for item in labels):
        update = {
            key: props[key]
            for key in (
                "title",
                "description",
                "severity",
                "status",
                "owner",
                "classification",
                "classificationComment",
                "classificationReason",
            )
            if key in props
        }
        update["labels"] = labels + [{"labelName": LABEL}]
        arm("PUT", url + API, access_token, {"properties": update}, incident["etag"])
        print("label_added", row["incident_id"], row["event_id"], flush=True)

    comment_id = str(uuid.uuid5(NAMESPACE, row["event_id"]))
    comment_url = url + "/comments/" + comment_id + API
    try:
        comment = arm("GET", comment_url, access_token)
        if row["event_id"] not in comment["properties"]["message"]:
            raise RuntimeError("comment ID collision")
    except RuntimeError as error:
        if "HTTP 404" not in str(error):
            raise
        message = (
            "SVHWB-1442 synthetic replay only: AiSOC first triage verdict "
            + row["verdict"]
            + "; measured model calls for run "
            + str(row["calls"])
            + ". AiSOC alert "
            + row["alert_id"]
            + ", run "
            + row["run_id"]
            + ", event "
            + row["event_id"]
            + ". Not a human-approved disposition."
        )
        arm("PUT", comment_url, access_token, {"properties": {"message": message}})
        print("comment_added", row["incident_id"], row["event_id"], flush=True)


def main():
    if dt.datetime.now(dt.UTC) >= DEADLINE:
        print("expired; no writes")
        return
    allowed = set(json.loads(MANIFEST.read_text()))
    if len(allowed) != 3673:
        raise RuntimeError("source manifest must contain exactly 3673 IDs")
    with sqlite3.connect(ROOT / "delivered.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS delivered (event_id TEXT PRIMARY KEY, at TEXT NOT NULL)")
        seen = {row[0] for row in db.execute("SELECT event_id FROM delivered")}
        rows = [row for row in ledger_rows() if row["event_id"] not in seen and check(row, allowed)]
        if not rows:
            return
        access_token = token()
        for row in rows[:PER_TICK]:
            deliver(row, access_token)
            db.execute("INSERT INTO delivered (event_id, at) VALUES (?, ?)", (row["event_id"], dt.datetime.now(dt.UTC).isoformat()))
            db.commit()
            print("recorded", row["event_id"], flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, urllib.error.URLError) as error:
        print(f"replay bridge failure: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)

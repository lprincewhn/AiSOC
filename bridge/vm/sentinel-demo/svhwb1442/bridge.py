#!/usr/bin/env python3
"""Site-local, single-synthetic-incident Sentinel verdict marker."""

import datetime as dt
import json
import pathlib
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = pathlib.Path("/etc/aisoc/sentinel-demo/svhwb1442")
EVENT = "f0b753d7-ffbd-4ca2-a23d-20b50c06318a"
RUN = "05e55d67-5dd5-5139-954a-885271853b27"
ALERT = "196608bb-e21b-5ebf-932e-cba202b196a4"
INCIDENT = "d5efe556-8bfa-4a7a-9965-638e26154731"
TITLE = "SVHWB1442-SENTINEL-20261210T034909Z synthetic polling validation"
LABEL = "AiSOC-SVHWB1442-Verdict-Benign-20261210"
BASE = (
    "https://management.azure.com/subscriptions/10564893-ecc3-4a6d-b505-53bcbe89dd8e/"
    "resourceGroups/rg-svhwb1223-sentinel-sea/providers/Microsoft.OperationalInsights/"
    "workspaces/law-svhwb1223-hids-sea/providers/Microsoft.SecurityInsights/incidents/" + INCIDENT
)
API = "?api-version=2024-03-01"
COMMENT_ID = str(uuid.uuid5(uuid.NAMESPACE_URL, "svhwb1442:" + EVENT))
DEADLINE = dt.datetime(2026, 12, 10, 5, 30, tzinfo=dt.UTC)


def sql():
    query = (
        """
    SELECT row_to_json(x)::text FROM (
      SELECT e.id::text AS event_id, e.payload->>'verdict' AS verdict,
             r.status AS run_status, r.measured_call_count AS calls,
             a.external_id AS incident_id, a.title AS title, a.connector_type AS source,
             a.status AS alert_status
      FROM investigation_events e
      JOIN investigation_runs r ON r.id=e.run_id AND r.tenant_id=e.tenant_id
      JOIN alerts a ON a.id::text=r.case_id AND a.tenant_id=r.tenant_id
      WHERE e.id='"""
        + EVENT
        + """' AND e.run_id='"""
        + RUN
        + """'
        AND a.id='"""
        + ALERT
        + """'
        AND a.tenant_id='00000000-0000-0000-0000-000000000001'
        AND e.kind='triage_verdict'
    ) x
    """
    )
    result = subprocess.run(
        [
            "docker",
            "exec",
            "aisoc-postgres",
            "sh",
            "-c",
            'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "$1"',
            "sh",
            query,
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    rows = result.stdout.splitlines()
    if len(rows) != 1:
        raise RuntimeError("expected exactly one committed verdict event")
    row = json.loads(rows[0])
    if (
        row["event_id"] != EVENT
        or row["run_status"] != "completed"
        or row["verdict"] != "benign"
        or row["incident_id"] != INCIDENT
        or row["title"] != TITLE
        or row["source"] != "microsoft_sentinel"
        or row["alert_status"] != "triaged"
    ):
        raise RuntimeError("verdict/source/incident invariants failed")
    return row


def token():
    req = urllib.request.Request(
        "http://169.254.169.254/metadata/identity/oauth2/token?"
        + urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://management.azure.com/"}),
        headers={"Metadata": "true"},
    )
    with urllib.request.urlopen(req, timeout=10) as response:
        return json.load(response)["access_token"]


def arm(method, url, access_token, payload=None, etag=None):
    headers = {"Authorization": "Bearer " + access_token}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if etag is not None:
        headers["If-Match"] = etag
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def main():
    if dt.datetime.now(dt.UTC) >= DEADLINE:
        print("expired: no Sentinel writes")
        return
    with sqlite3.connect(ROOT / "delivered.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS delivered (event_id TEXT PRIMARY KEY, at TEXT NOT NULL)")
        if db.execute("SELECT 1 FROM delivered WHERE event_id=?", (EVENT,)).fetchone():
            return
        row = sql()
        access_token = token()
        incident = arm("GET", BASE + API, access_token)
        p = incident["properties"]
        if incident["name"].lower() != INCIDENT or p["title"] != TITLE or p["status"] != "New" or p["severity"] != "Low":
            raise RuntimeError("Sentinel incident invariants failed")
        labels = p.get("labels") or []
        if not any(item.get("labelName") == LABEL for item in labels):
            update = {k: p[k] for k in ("title", "description", "severity", "status") if k in p}
            for key in ("owner", "classification", "classificationComment", "classificationReason"):
                if key in p:
                    update[key] = p[key]
            update["labels"] = labels + [{"labelName": LABEL}]
            arm("PUT", BASE + API, access_token, {"properties": update}, incident["etag"])
            print("label_added event=" + EVENT + " measured_calls=" + str(row["calls"]))
        comment_url = BASE + "/comments/" + COMMENT_ID + API
        try:
            comment = arm("GET", comment_url, access_token)
            if EVENT not in comment["properties"]["message"]:
                raise RuntimeError("comment ID collision")
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            arm(
                "PUT",
                comment_url,
                access_token,
                {
                    "properties": {
                        "message": "SVHWB-1442 synthetic AiSOC auto-triage completed: benign; "
                        "upstream model calls unverified (measured 0). "
                        "Ledger event " + EVENT + "; run " + RUN + "."
                    }
                },
                None,
            )
            print("comment_added id=" + COMMENT_ID)
        db.execute("INSERT INTO delivered (event_id, at) VALUES (?, ?)", (EVENT, dt.datetime.now(dt.UTC).isoformat()))
        db.commit()
        print("delivered event=" + EVENT)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, urllib.error.URLError) as error:
        print("synthetic marker failed: " + type(error).__name__ + ": " + str(error), file=sys.stderr)
        sys.exit(1)

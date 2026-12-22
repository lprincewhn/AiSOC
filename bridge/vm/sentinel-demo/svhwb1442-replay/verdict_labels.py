#!/usr/bin/env python3
"""Site-local, allowlisted first-verdict labels for the SVHWB-1442 replay."""

import base64
import datetime as dt
import email.utils
import json
import pathlib
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path("/etc/aisoc/sentinel-demo/svhwb1442-replay")
MANIFEST = ROOT / "source_ids.json"
NAMESPACE = uuid.UUID("732ae9d5-3cc3-4865-b89f-917cfb93e48b")
TITLE_RE = re.compile(r"^SVHWB1442-REPLAY-([0-9a-f-]{36}) ")
LABEL_PREFIX = "AiSOC-SVHWB1442-Verdict-"
TRIAGED_LABEL = "AiSOC-SVHWB1442-Replay-Triaged"
PILOT_SOURCE = "002a1293-66d3-5629-b394-8855391f475a"
VERDICTS = {"benign", "benign_true_positive", "false_positive", "needs_review", "true_positive"}
TENANT = "00000000-0000-0000-0000-000000000001"
ARM = (
    "https://management.azure.com/subscriptions/10564893-ecc3-4a6d-b505-53bcbe89dd8e/"
    "resourceGroups/rg-svhwb1223-sentinel-sea/providers/Microsoft.OperationalInsights/"
    "workspaces/law-svhwb1223-hids-sea/providers/Microsoft.SecurityInsights/incidents/"
)
API = "?api-version=2024-03-01"
PER_TICK = 100
DEADLINE = dt.datetime(2026, 12, 12, 6, tzinfo=dt.UTC)


def ledger_rows():
    sql = """
    SELECT row_to_json(x)::text FROM (
      SELECT a.id::text AS alert_id, a.title, a.external_id AS incident_id,
             a.status AS alert_status, a.tenant_id::text AS tenant_id,
             r.id::text AS run_id, r.status AS run_status,
             e.id::text AS event_id, e.payload->>'verdict' AS verdict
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
    req = urllib.request.Request(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F",
        headers={"Metadata": "true"},
    )
    with urllib.request.urlopen(req, timeout=15) as result:
        value = json.load(result)["access_token"]
    payload = value.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("oid") != "2ebcfc48-9bc8-4573-9bf1-44660417a18f" or claims.get("tid") != "16b3c013-d300-468d-ac64-7eda0820b6d3":
        raise RuntimeError("IMDS token identity mismatch")
    return value


def request(method, url, access_token, payload=None, etag=None):
    headers = {"Authorization": "Bearer " + access_token}
    if payload is not None:
        headers["Content-Type"] = "application/json"
    if etag is not None:
        headers["If-Match"] = etag
    req = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None, headers=headers, method=method)
    for attempt in range(5):
        try:
            with urllib.request.urlopen(req, timeout=45) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 4:
                raise RuntimeError(f"Sentinel {method} failed HTTP {error.code}") from error
            retry_after = error.headers.get("Retry-After")
            try:
                delay = float(retry_after) if retry_after else 2**attempt
            except ValueError:
                delay = (email.utils.parsedate_to_datetime(retry_after) - dt.datetime.now(dt.UTC)).total_seconds()
            print("Sentinel retry", error.code, "attempt", attempt + 1, flush=True)
            time.sleep(max(1, min(120, delay)))
    raise RuntimeError("Sentinel retries exhausted")


def checked_row(row, allowed):
    match = TITLE_RE.match(row["title"])
    if match is None:
        raise RuntimeError("unexpected alert title")
    source_id = match.group(1)
    if (
        source_id not in allowed
        or row["incident_id"] != str(uuid.uuid5(NAMESPACE, source_id))
        or row["tenant_id"] != TENANT
        or row["run_status"] != "completed"
        or row["alert_status"] != "triaged"
        or row["verdict"] not in VERDICTS
    ):
        raise RuntimeError("source, mapping, status or verdict invariant failed")
    return source_id


def deliver(row, access_token):
    url = ARM + row["incident_id"] + API
    incident = request("GET", url, access_token)
    props = incident["properties"]
    if incident["name"].lower() != row["incident_id"] or props["title"].rstrip() != row["title"] or props["status"] != "New":
        raise RuntimeError("Sentinel incident ID/title/status invariant failed")
    labels = props.get("labels") or []
    names = {item["labelName"] for item in labels}
    add_triaged = TRIAGED_LABEL not in names
    if add_triaged:
        source_id = TITLE_RE.match(row["title"]).group(1)
        if source_id != PILOT_SOURCE:
            raise RuntimeError("previous bridge has not confirmed this Incident")
        with sqlite3.connect(ROOT / "delivered.sqlite") as db:
            delivered = db.execute("SELECT count(*) FROM delivered WHERE event_id=?", (row["event_id"],)).fetchone()[0]
        if delivered != 1:
            raise RuntimeError("pilot bridge delivery not confirmed")
    expected = LABEL_PREFIX + row["verdict"]
    present = {name for name in names if name.startswith(LABEL_PREFIX)}
    if present - {expected}:
        raise RuntimeError("conflicting verdict label; manual review required")
    if add_triaged or expected not in present:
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
        update["labels"] = (
            labels
            + ([{"labelName": TRIAGED_LABEL}] if add_triaged else [])
            + ([{"labelName": expected}] if expected not in present else [])
        )
        request("PUT", url, access_token, {"properties": update}, incident["etag"])
        print("label_added", row["incident_id"], expected, flush=True)


def main():
    if dt.datetime.now(dt.UTC) >= DEADLINE:
        raise RuntimeError("verdict label write deadline passed")
    raw_ids = json.loads(MANIFEST.read_text())
    allowed = set(raw_ids)
    if len(raw_ids) != 3673 or len(allowed) != 3673:
        raise RuntimeError("source manifest must contain exactly 3673 unique IDs")
    rows = ledger_rows()
    if len(rows) != 3673 or len({checked_row(row, allowed) for row in rows}) != 3673:
        raise RuntimeError("first-verdict set does not match the source manifest")
    if {TITLE_RE.match(row["title"]).group(1) for row in rows} != allowed:
        raise RuntimeError("first-verdict set differs from source manifest")
    with sqlite3.connect(ROOT / "verdict_labels.sqlite") as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS applied (source_id TEXT PRIMARY KEY,"
            " event_id TEXT NOT NULL, verdict TEXT NOT NULL, at TEXT NOT NULL)"
        )
        done = {source: (event, verdict) for source, event, verdict in db.execute("SELECT source_id, event_id, verdict FROM applied")}
        for row in rows:
            source = TITLE_RE.match(row["title"]).group(1)
            if source in done and done[source] != (row["event_id"], row["verdict"]):
                raise RuntimeError("first-verdict changed since earlier delivery")
        pending = [row for row in rows if TITLE_RE.match(row["title"]).group(1) not in done]
        if not pending:
            print("complete", len(done), flush=True)
            return
        access_token = token()
        for row in pending[:PER_TICK]:
            deliver(row, access_token)
            source = TITLE_RE.match(row["title"]).group(1)
            db.execute(
                "INSERT INTO applied VALUES (?, ?, ?, ?)", (source, row["event_id"], row["verdict"], dt.datetime.now(dt.UTC).isoformat())
            )
            db.commit()
        print("confirmed", db.execute("SELECT count(*) FROM applied").fetchone()[0], "of", len(rows), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error, subprocess.SubprocessError, urllib.error.URLError) as error:
        print(f"verdict label failure: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)

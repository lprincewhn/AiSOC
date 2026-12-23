#!/usr/bin/env python3
"""One-shot, resumable import of the private, allowlisted AiSOC export."""

import datetime as dt
import email.utils
import hashlib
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
EXPORT = pathlib.Path("/root/aisoc-svhwb1442-export")
MANIFEST = ROOT / "source_ids.json"
NAMESPACE = uuid.UUID("732ae9d5-3cc3-4865-b89f-917cfb93e48b")
PILOT = "002a1293-66d3-5629-b394-8855391f475a"
PILOT_ALERT = "18a1b58e-ca03-5d62-93f0-6fac3175a1a8"
MARKER = "AiSOC-SVHWB1442-Replay-Triaged"
API = "?api-version=2024-03-01"
ARM = (
    "https://management.azure.com/subscriptions/10564893-ecc3-4a6d-b505-53bcbe89dd8e/"
    "resourceGroups/rg-svhwb1223-sentinel-sea/providers/Microsoft.OperationalInsights/"
    "workspaces/law-svhwb1223-hids-sea/providers/Microsoft.SecurityInsights/incidents/"
)
PREFIX = "SVHWB1442-REPLAY-"
DEADLINE = dt.datetime(2026, 12, 17, 6, tzinfo=dt.UTC)


def command(*args, input_text=None):
    return subprocess.run(args, input=input_text, check=True, capture_output=True, text=True, timeout=180).stdout.strip()


def sql(query):
    return command(
        "docker",
        "exec",
        "-i",
        "aisoc-postgres",
        "sh",
        "-c",
        'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At',
        input_text=query,
    )


def sources():
    actual = {}
    with (EXPORT / "alerts.jsonl").open(encoding="utf-8") as file:
        for line in file:
            alert = json.loads(line)
            source_id = str(uuid.UUID(alert["id"]))
            if source_id in actual:
                raise RuntimeError("duplicate source ID")
            actual[source_id] = alert
    expected = json.loads(MANIFEST.read_text())
    if len(actual) != 3673 or len(expected) != 3673 or set(actual) != set(expected):
        raise RuntimeError("manifest and export do not match")
    if PILOT not in actual:
        raise RuntimeError("pilot missing from export")
    return actual


def verify_backup():
    hashes = {}
    for line in (EXPORT / "SHA256SUMS").read_text().splitlines():
        digest, filename = line.split(maxsplit=1)
        hashes[pathlib.Path(filename.lstrip("*")).name] = digest
    for name in ("alerts.jsonl", "aisoc-before-replay.dump"):
        digest = hashlib.sha256()
        with (EXPORT / name).open("rb") as file:
            for block in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(block)
        if digest.hexdigest() != hashes.get(name):
            raise RuntimeError("backup digest mismatch: " + name)


def imds():
    url = "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F"
    with urllib.request.urlopen(urllib.request.Request(url, headers={"Metadata": "true"}), timeout=15) as result:
        token = json.load(result)["access_token"]
    import base64

    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("oid") != "2ebcfc48-9bc8-4573-9bf1-44660417a18f" or claims.get("tid") != "16b3c013-d300-468d-ac64-7eda0820b6d3":
        raise RuntimeError("unexpected managed identity")
    return token


def request(method, url, token, body=None, headers=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": "Bearer " + token,
            **({"Content-Type": "application/json"} if body is not None else {}),
            **(headers or {}),
        },
        method=method,
    )
    with urllib.request.urlopen(req, timeout=45) as response:
        return json.load(response)


def incident_id(source_id):
    return str(uuid.uuid5(NAMESPACE, source_id))


def title(alert):
    safe = re.sub(r"[\x00-\x1f\x7f]+", " ", alert["title"]).strip()
    return (PREFIX + alert["id"] + " " + safe)[:250]


def verify_incident(incident, source_id):
    if (
        incident["name"].lower() != incident_id(source_id)
        or not incident["properties"]["title"].startswith(PREFIX + source_id + " ")
        or incident["properties"]["status"] != "New"
    ):
        raise RuntimeError("existing Incident does not match allowed source")


def pilot_rearm(token):
    source_id = PILOT
    url = ARM + incident_id(source_id) + API
    incident = request("GET", url, token)
    verify_incident(incident, source_id)
    props = incident["properties"]
    labels = props.get("labels") or []
    updated = [item for item in labels if item.get("labelName") != MARKER]
    if len(updated) == len(labels):
        raise RuntimeError("pilot marker is absent; abort clear for manual inspection")
    fields = ("title", "description", "severity", "status", "owner", "classification", "classificationComment", "classificationReason")
    body = {key: props[key] for key in fields if key in props}
    body["labels"] = updated
    request("PUT", url, token, {"properties": body}, {"If-Match": incident["etag"]})
    print("pilot marker removed for one post-clear ingest", flush=True)


def preflight():
    data = sources()
    verify_backup()
    ids = set(sql("SELECT id::text FROM alerts;").splitlines())
    expected = set(data) | {PILOT_ALERT}
    if ids != expected:
        raise RuntimeError(f"live alert IDs differ from backup plus pilot: {len(ids)} live")
    enabled = sql("SELECT is_enabled::text FROM connectors WHERE id='cbb368de-c581-4db5-bbc9-69a53d58f009';")
    if enabled != "true":
        raise RuntimeError("Sentinel connector not enabled")
    if command("docker", "inspect", "-f", "{{.State.Running}}", "aisoc-connectors") != "true":
        raise RuntimeError("connector container is not running")
    pilot = request("GET", ARM + incident_id(PILOT) + API, imds())
    verify_incident(pilot, PILOT)
    if not any(item.get("labelName") == MARKER for item in pilot["properties"].get("labels") or []):
        raise RuntimeError("pilot not marked by verified bridge")
    digest = sql("SELECT md5(string_agg(id::text, ',' ORDER BY id::text)) FROM alerts;")
    print("preflight passed", len(data), "source IDs + pilot, live", len(ids), flush=True)
    return digest


def clear(digest):
    command("docker", "stop", "aisoc-connectors")
    try:
        # The table lock and digest check prevent clearing a changed live set.
        statement = f"""
        BEGIN;
        LOCK TABLE alerts IN ACCESS EXCLUSIVE MODE;
        DO $check$ BEGIN
          IF (SELECT count(*) FROM alerts) != 3674 OR
             (SELECT md5(string_agg(id::text, ',' ORDER BY id::text)) FROM alerts) != '{digest}'
          THEN RAISE EXCEPTION 'live alert set changed'; END IF;
        END $check$;
        DELETE FROM alerts;
        SELECT 'remaining', count(*) FROM alerts;
        COMMIT;
        """
        output = sql(statement)
        if "remaining|0" not in output:
            raise RuntimeError("clear confirmation missing")
        print("cleared 3674 live alerts (3673 export + temporary pilot)", flush=True)
        pilot_rearm(imds())
    finally:
        command("docker", "start", "aisoc-connectors")
        print("connector restarted", flush=True)


def retry_after(error, attempt):
    value = error.headers.get("Retry-After")
    if value:
        try:
            seconds = float(value)
        except ValueError:
            parsed = email.utils.parsedate_to_datetime(value)
            seconds = (parsed - dt.datetime.now(dt.UTC)).total_seconds()
        return max(1, min(300, seconds))
    return min(120, 2**attempt)


def create(alert, token):
    source_id = alert["id"]
    url = ARM + incident_id(source_id) + API
    description = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", " ", (alert.get("description") or "") + "\nOriginal title: " + alert["title"])[
        :1900
    ]
    severity = str(alert.get("severity", "")).lower()
    sentinel_severity = {"critical": "High", "high": "High", "medium": "Medium", "low": "Low", "informational": "Informational"}.get(
        severity
    )
    if sentinel_severity is None:
        raise RuntimeError("unmapped original severity: " + severity)
    body = {
        "properties": {
            "title": title(alert),
            "description": description,
            "severity": sentinel_severity,
            "status": "New",
            "labels": [{"labelName": "SVHWB1442-Replay-Source"}],
        }
    }
    for attempt in range(9):
        try:
            incident = request("PUT", url, token, body, {"If-None-Match": "*"})
            verify_incident(incident, source_id)
            return
        except urllib.error.HTTPError as error:
            if error.code in (409, 412):
                verify_incident(request("GET", url, token), source_id)
                return
            if error.code not in (429, 500, 502, 503, 504) or attempt == 8:
                raise
            delay = retry_after(error, attempt)
            print("Sentinel retry", error.code, "attempt", attempt + 1, "delay_seconds", delay, flush=True)
            time.sleep(delay)
    raise RuntimeError("Incident import retries exhausted")


def replay():
    data = sources()
    with sqlite3.connect(ROOT / "created.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS created (source_id TEXT PRIMARY KEY, at TEXT NOT NULL)")
        recorded = {row[0] for row in db.execute("SELECT source_id FROM created")}
        if not recorded.issubset(data.keys()):
            raise RuntimeError("unrecognized progress ID")
        token = imds()
        for index, (source_id, alert) in enumerate(data.items(), 1):
            if dt.datetime.now(dt.UTC) >= DEADLINE:
                raise RuntimeError("replay deadline reached")
            if source_id in recorded:
                continue
            if source_id == PILOT:
                verify_incident(request("GET", ARM + incident_id(PILOT) + API, token), PILOT)
            else:
                create(alert, token)
            db.execute("INSERT INTO created VALUES (?, ?)", (source_id, dt.datetime.now(dt.UTC).isoformat()))
            db.commit()
            if index % 50 == 0 or index == len(data):
                print("confirmed", index, "of", len(data), flush=True)
            time.sleep(0.35)
        print("replay complete", db.execute("SELECT count(*) FROM created").fetchone()[0], flush=True)


def main():
    if dt.datetime.now(dt.UTC) >= DEADLINE:
        raise RuntimeError("replay deadline passed")
    if sys.argv[1:] == ["prepare"]:
        digest = preflight()
        clear(digest)
    elif sys.argv[1:] == ["replay"]:
        replay()
    else:
        raise RuntimeError("usage: replay-loader.py prepare|replay")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError, sqlite3.Error, subprocess.SubprocessError, urllib.error.URLError) as error:
        print("replay loader failed:", type(error).__name__, str(error), file=sys.stderr)
        sys.exit(1)

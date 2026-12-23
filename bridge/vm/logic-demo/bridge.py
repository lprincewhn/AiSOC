#!/usr/bin/env python3
"""Site-local, synthetic-tenant-only AiSOC outcome to Logic App bridge."""

import datetime
import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request

ROOT = pathlib.Path(os.environ.get("AISOC_BRIDGE_STATE_DIR", "/etc/aisoc/logic-demo"))
CONFIG_ROOT = pathlib.Path(os.environ.get("AISOC_BRIDGE_CONFIG_DIR", str(ROOT)))
TENANT = "00000000-0000-0000-0000-000000000001"


def rows(baseline):
    query = f"""
    SELECT row_to_json(outcomes)::text FROM (
      SELECT e.id::text AS id, 'aisoc.triage.completed' AS type,
             a.id::text AS alert_id, e.created_at AS occurred_at,
             e.payload->>'verdict' AS disposition, r.id::text AS run_id
      FROM investigation_events e
      JOIN investigation_runs r ON r.id=e.run_id AND r.tenant_id=e.tenant_id
      JOIN alerts a ON a.id::text=r.case_id AND a.tenant_id=r.tenant_id
      WHERE e.kind='triage_verdict' AND r.status='completed'
        AND e.payload->>'verdict' IS NOT NULL
        AND a.tenant_id='{TENANT}' AND a.created_at >= '{baseline}'::timestamptz
        AND e.created_at >= '{baseline}'::timestamptz
        AND (a.title LIKE 'SVHWB1380-%' OR a.raw_event::text LIKE '%SVHWB1380-%')
      UNION ALL
      SELECT e.id::text, 'aisoc.feedback.recorded',
             a.id::text, e.occurred_at, e.metadata->>'disposition', NULL::text
      FROM alert_sla_events e
      JOIN alerts a ON a.id=e.alert_id AND a.tenant_id=e.tenant_id
      WHERE e.event_type='resolved' AND e.actor_id IS NOT NULL
        AND e.metadata->>'disposition' IS NOT NULL
        AND a.tenant_id='{TENANT}' AND a.created_at >= '{baseline}'::timestamptz
        AND e.occurred_at >= '{baseline}'::timestamptz
        AND (a.title LIKE 'SVHWB1380-%' OR a.raw_event::text LIKE '%SVHWB1380-%')
    ) outcomes ORDER BY occurred_at, id
    """
    if os.environ.get("AISOC_BRIDGE_USE_PSQL") == "1":
        required = ("PGHOST", "PGDATABASE", "PGUSER", "PGPASSWORD")
        missing = [name for name in required if not os.environ.get(name)]
        if missing:
            raise ValueError("missing PostgreSQL configuration: " + ", ".join(missing))
        command = ["psql", "-v", "ON_ERROR_STOP=1", "-At", "-c", query]
    else:
        command = [
            "docker",
            "exec",
            "aisoc-postgres",
            "sh",
            "-c",
            'exec psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -c "$1"',
            "sh",
            query,
        ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=True)
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def main():
    baseline = (CONFIG_ROOT / "baseline").read_text().strip()
    baseline = datetime.datetime.fromisoformat(baseline.replace("Z", "+00:00"))
    if baseline.tzinfo is None:
        raise ValueError("baseline must include a timezone")
    callback = (CONFIG_ROOT / "callback-url").read_text().strip()
    if not callback.startswith("https://"):
        raise ValueError("Logic App callback must use HTTPS")
    with sqlite3.connect(ROOT / "delivered.sqlite") as db:
        db.execute("CREATE TABLE IF NOT EXISTS delivered (id TEXT PRIMARY KEY, at TEXT NOT NULL)")
        for event in rows(baseline.isoformat()):
            if db.execute("SELECT 1 FROM delivered WHERE id=?", (event["id"],)).fetchone():
                continue
            payload = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
            request = urllib.request.Request(
                callback,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=20) as response:
                    ack = json.load(response)
                    if response.status != 200 or ack.get("event_id") != event["id"]:
                        raise RuntimeError(f"unconfirmed Logic App delivery: {event['id']}")
            except urllib.error.HTTPError as error:
                raise RuntimeError(f"Logic App rejected event {event['id']}: HTTP {error.code}") from error
            except urllib.error.URLError as error:
                raise RuntimeError(f"Logic App delivery failed for event {event['id']}") from error
            db.execute(
                "INSERT INTO delivered (id, at) VALUES (?, ?)",
                (event["id"], datetime.datetime.now(datetime.UTC).isoformat()),
            )
            db.commit()
            print(f"delivered {event['type']} alert={event['alert_id']} event={event['id']}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, sqlite3.Error) as error:
        print(f"bridge failure: {error}", file=sys.stderr)
        sys.exit(1)

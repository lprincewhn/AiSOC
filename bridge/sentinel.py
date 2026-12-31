#!/usr/bin/env python3
"""Opt-in Sentinel incident investigation bridge."""

import json
import os
import pathlib
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

API_VERSION = "2024-03-01"
RISK = {"low", "medium", "high", "critical"}
LABEL_PREFIX = "AiSOC-Investigation-"
VERDICTS = {"benign", "benign_true_positive", "false_positive", "needs_review", "true_positive"}


class RequestError(RuntimeError):
    def __init__(self, method, status):
        self.status = status
        super().__init__(f"{method} request failed: HTTP {status}")


def config():
    required = (
        "AISOC_SENTINEL_TENANT_ID",
        "AISOC_AGENTS_URL",
        "AISOC_AGENTS_TOKEN_FILE",
        "AISOC_SENTINEL_CREDENTIAL_FILE",
        "AISOC_BRIDGE_STATE_DIR",
        "PGHOST",
        "PGDATABASE",
        "PGUSER",
        "PGPASSWORD",
    )
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise ValueError("missing configuration: " + ", ".join(missing))
    concurrency()
    tenant = str(uuid.UUID(os.environ["AISOC_SENTINEL_TENANT_ID"]))
    base = os.environ["AISOC_AGENTS_URL"].rstrip("/")
    if urllib.parse.urlsplit(base).scheme not in ("http", "https") or not urllib.parse.urlsplit(base).netloc:
        raise ValueError("invalid Agents URL")
    cred = json.loads(pathlib.Path(os.environ["AISOC_SENTINEL_CREDENTIAL_FILE"]).read_text())
    for key in ("tenant", "appId", "password", "subscriptionId", "resourceGroup", "workspaceName"):
        if not isinstance(cred.get(key), str) or not cred[key]:
            raise ValueError("missing Sentinel credential field: " + key)
    for key in ("subscriptionId", "resourceGroup", "workspaceName"):
        if not re.fullmatch(r"[\w.-]+", cred[key], flags=re.ASCII):
            raise ValueError("invalid Sentinel resource field: " + key)
    for key in ("tenant", "appId", "subscriptionId"):
        uuid.UUID(cred[key])
    return tenant, base, cred


def concurrency():
    value = int(os.environ.get("AISOC_BRIDGE_CONCURRENCY", "5"))
    if value < 1 or value > 32:
        raise ValueError("AISOC_BRIDGE_CONCURRENCY must be between 1 and 32")
    return value


def query(sql):
    result = subprocess.run(
        ["psql", "-X", "-v", "ON_ERROR_STOP=1", "-At", "-c", sql], check=True, capture_output=True, text=True, timeout=30
    )
    return [json.loads(line) for line in result.stdout.splitlines() if line]


def candidates(tenant, pending_ids):
    pending = ", ".join(f"'{uuid.UUID(alert_id)}'::uuid" for alert_id in pending_ids)
    time_scope = "a.created_at >= NOW() - INTERVAL '5 minutes' AND a.created_at <= NOW()"
    if pending:
        time_scope = f"({time_scope} OR a.id IN ({pending}))"
    sql = f"""
    SELECT row_to_json(x)::text FROM (
      SELECT a.id::text AS alert_id, a.external_id AS incident_id,
             a.title, a.description, a.severity,
             e.id::text AS verdict_event, e.payload->>'verdict' AS verdict
      FROM alerts a
      JOIN investigation_runs r ON r.case_id=a.id::text AND r.tenant_id=a.tenant_id
      JOIN investigation_events e ON e.run_id=r.id AND e.tenant_id=r.tenant_id
      WHERE a.tenant_id='{tenant}' AND a.connector_type='microsoft_sentinel'
        AND e.kind='triage_verdict' AND e.payload->>'verdict' IS NOT NULL
        AND r.status='completed'
        AND {time_scope}
      ORDER BY a.created_at, a.id, e.created_at, e.id
    ) x
    """
    result = {}
    for row in query(sql):
        try:
            uuid.UUID(row["alert_id"])
            uuid.UUID(row["incident_id"])
        except (ValueError, TypeError):
            continue
        result.setdefault(row["alert_id"], row)
    return list(result.values())


def http_json(method, url, *, headers=None, body=None):
    request = urllib.request.Request(
        url,
        method=method,
        headers=headers or {},
        data=json.dumps(body).encode() if body is not None else None,
    )
    try:
        with urllib.request.urlopen(request, timeout=40) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RequestError(method, error.code) from error
    except urllib.error.URLError as error:
        raise RuntimeError(f"{method} request failed: network error") from error


def sentinel_token(cred):
    token_url = f"https://login.microsoftonline.com/{cred['tenant']}/oauth2/v2.0/token"
    body = urllib.parse.urlencode(
        {
            "client_id": cred["appId"],
            "client_secret": cred["password"],
            "grant_type": "client_credentials",
            "scope": "https://management.azure.com/.default",
        }
    ).encode()
    request = urllib.request.Request(token_url, method="POST", data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.load(response)["access_token"]
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Sentinel token request failed: HTTP {error.code}") from error
    except urllib.error.URLError as error:
        raise RuntimeError("Sentinel token request failed: network error") from error


def incident_url(cred, incident_id):
    return (
        "https://management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroup}"
        "/providers/Microsoft.OperationalInsights/workspaces/{workspaceName}"
        "/providers/Microsoft.SecurityInsights/incidents/".format(**cred)
        + str(uuid.UUID(incident_id))
        + "?api-version="
        + API_VERSION
    )


def read_incident(row, cred, access_token):
    incident = http_json("GET", incident_url(cred, row["incident_id"]), headers={"Authorization": "Bearer " + access_token})
    props = incident["properties"]
    if incident["name"].lower() != row["incident_id"].lower() or props["title"].rstrip() != row["title"].rstrip():
        raise RuntimeError("Sentinel Incident identity/title mismatch")
    return incident


def agent_headers(tenant, token):
    return {"Authorization": "Bearer " + token, "X-AiSOC-Tenant-ID": tenant, "Content-Type": "application/json"}


def labels_for(run):
    if run.get("status") != "completed":
        raise ValueError("investigation has not completed successfully")
    plan = run.get("responder")
    if not isinstance(plan, dict) or plan.get("dry_run") is not True:
        raise ValueError("completed investigation has no dry-run response plan")
    risk = plan.get("risk_level")
    if risk not in RISK:
        raise ValueError("unexpected response risk level")
    if not isinstance(plan.get("recommended_actions"), list) or not plan["recommended_actions"]:
        raise ValueError("completed investigation has no proposed actions; review before labeling")
    result = {LABEL_PREFIX + "Completed", LABEL_PREFIX + "Risk-" + risk.title()}
    for field, label in (
        ("containment_steps", "Containment"),
        ("eradication_steps", "Eradication"),
        ("recovery_steps", "Recovery"),
        ("recommended_actions", "Actions-Proposed"),
    ):
        if isinstance(plan.get(field), list) and plan[field]:
            result.add(LABEL_PREFIX + label)
    return result


def verdict_label(row):
    verdict = row["verdict"]
    if verdict not in VERDICTS:
        raise ValueError("unexpected triage verdict")
    return "AiSOC-Triage-Verdict-" + verdict


def response_comment(run, row, run_id):
    plan = run["responder"]
    lines = [
        "AiSOC deep investigation proposed response (dry-run; review before execution).",
        "Alert: " + row["alert_id"] + "; run: " + run_id,
    ]
    for field, heading in (
        ("recommended_actions", "Recommended actions"),
        ("containment_steps", "Containment"),
        ("eradication_steps", "Eradication"),
        ("recovery_steps", "Recovery"),
    ):
        items = plan.get(field, [])
        if not isinstance(items, list):
            raise ValueError("invalid response plan steps")
        if items:
            lines.append(heading + ":")
        for item in items[:10]:
            if isinstance(item, dict) and field == "recommended_actions":
                item = item.get("action")
            if not isinstance(item, str) or not item.strip():
                raise ValueError("invalid response recommendation")
            lines.append("- " + " ".join(item.split())[:400])
        if len(items) > 10:
            lines.append("- Additional steps omitted; review the full plan in AiSOC.")
    return "\n".join(lines)


def write_labels(row, cred, access_token, desired):
    incident = read_incident(row, cred, access_token)
    props = incident["properties"]
    existing = props.get("labels") or []
    names = {item["labelName"] for item in existing}
    if desired <= names:
        return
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
    update["labels"] = existing + [{"labelName": name} for name in sorted(desired - names)]
    url = incident_url(cred, row["incident_id"])
    http_json(
        "PUT",
        url,
        headers={
            "Authorization": "Bearer " + access_token,
            "Content-Type": "application/json",
            "If-Match": incident["etag"],
        },
        body={"properties": update},
    )
    after = read_incident(row, cred, access_token)
    if not desired <= {item["labelName"] for item in after["properties"].get("labels") or []}:
        raise RuntimeError("Sentinel labels were not confirmed")


def write_comment(row, cred, access_token, run, run_id):
    comment_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "aisoc-sentinel-response/" + row["incident_id"] + "/" + run_id))
    incident_base, _, query_string = incident_url(cred, row["incident_id"]).partition("?")
    url = incident_base + "/comments/" + comment_id + "?" + query_string
    headers = {"Authorization": "Bearer " + access_token}
    message = response_comment(run, row, run_id)
    try:
        comment = http_json("GET", url, headers=headers)
    except RequestError as error:
        if error.status != 404:
            raise
        http_json("PUT", url, headers={**headers, "Content-Type": "application/json"}, body={"properties": {"message": message}})
        comment = http_json("GET", url, headers=headers)
    if comment["properties"]["message"] != message:
        raise RuntimeError("Sentinel comment ID collision or content mismatch")


def main(*, cleanup=True):
    tenant, base, cred = config()
    agent_token = pathlib.Path(os.environ["AISOC_AGENTS_TOKEN_FILE"]).read_text().strip()
    if not agent_token:
        raise ValueError("empty Agents token")
    root = pathlib.Path(os.environ["AISOC_BRIDGE_STATE_DIR"])
    root.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(root / "sentinel.sqlite")) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS runs (alert_id TEXT PRIMARY KEY, verdict_event TEXT NOT NULL,"
            " incident_id TEXT NOT NULL, title TEXT NOT NULL, run_id TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0)"
        )
        if "response_delivered" not in {column[1] for column in db.execute("PRAGMA table_info(runs)")}:
            db.execute("ALTER TABLE runs ADD COLUMN response_delivered INTEGER NOT NULL DEFAULT 0")
        if "delivered_at" not in {column[1] for column in db.execute("PRAGMA table_info(runs)")}:
            db.execute("ALTER TABLE runs ADD COLUMN delivered_at TEXT")
        db.execute("CREATE TABLE IF NOT EXISTS scope (tenant TEXT NOT NULL, workspace TEXT NOT NULL)")
        workspace = "/".join(cred[key] for key in ("subscriptionId", "resourceGroup", "workspaceName"))
        scope = db.execute("SELECT tenant, workspace FROM scope").fetchone()
        if scope is None:
            db.execute("INSERT INTO scope VALUES (?, ?)", (tenant, workspace))
            db.commit()
        elif scope != (tenant, workspace):
            raise RuntimeError("state volume belongs to a different tenant or workspace")
        if cleanup:
            db.execute("UPDATE runs SET delivered_at=CURRENT_TIMESTAMP WHERE delivered=1 AND response_delivered=1 AND delivered_at IS NULL")
            db.execute("DELETE FROM runs WHERE delivered=1 AND response_delivered=1 AND delivered_at < datetime('now', '-7 days')")
            db.commit()
        db.execute("CREATE TABLE IF NOT EXISTS absent (alert_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS queued (alert_id TEXT PRIMARY KEY, payload TEXT NOT NULL)")
        known = {
            row[0]: row
            for row in db.execute("SELECT alert_id, verdict_event, incident_id, title, run_id, delivered, response_delivered FROM runs")
        }
        queued = {row[0]: json.loads(row[1]) for row in db.execute("SELECT alert_id, payload FROM queued ORDER BY rowid")}
        pending_ids = list(dict.fromkeys([alert_id for alert_id, previous in known.items() if not previous[6]] + list(queued)))
        rows = candidates(tenant, pending_ids)
        for row in rows:
            previous = known.get(row["alert_id"])
            if previous and (previous[1], previous[2], previous[3]) != (row["verdict_event"], row["incident_id"], row["title"]):
                raise RuntimeError("alert verdict or Incident mapping changed; manual review required")
        for row in rows:
            saved = queued.get(row["alert_id"])
            if saved and any(saved[key] != row[key] for key in ("verdict_event", "incident_id", "title")):
                raise RuntimeError("queued alert verdict or Incident mapping changed; manual review required")
            if row["alert_id"] not in known or not known[row["alert_id"]][6]:
                db.execute("INSERT OR IGNORE INTO queued VALUES (?, ?)", (row["alert_id"], json.dumps(row)))
                queued.setdefault(row["alert_id"], row)
        db.commit()
        pending = [row for row in queued.values() if row["alert_id"] not in known or not known[row["alert_id"]][6]]
        absent = dict(db.execute("SELECT alert_id, incident_id FROM absent"))
        pending = [row for row in pending if absent.get(row["alert_id"]) != row["incident_id"]]
        if not pending:
            return
        access_token = sentinel_token(cred)
        active = [row for row in pending if row["alert_id"] in known]
        waiting = [row for row in pending if row["alert_id"] not in known]
        limit = concurrency()
        selected = active + waiting[: max(0, limit - len(active))]
    errors = []
    with ThreadPoolExecutor(max_workers=limit) as pool:
        futures = [(row, pool.submit(process_candidate, root, row, tenant, base, cred, agent_token, access_token)) for row in selected]
        for row, future in futures:
            try:
                future.result()
            except BRIDGE_ERRORS as error:
                print(
                    f"Sentinel bridge candidate failed alert={row['alert_id']}: {type(error).__name__}: {error}",
                    file=sys.stderr,
                    flush=True,
                )
                errors.append(error)
    if errors:
        raise errors[0]


def process_candidate(root, row, tenant, base, cred, agent_token, access_token):
    # Each worker owns its SQLite connection; network calls never hold a write transaction.
    with closing(sqlite3.connect(root / "sentinel.sqlite", timeout=30)) as db, db:
        previous = db.execute(
            "SELECT alert_id, verdict_event, incident_id, title, run_id, delivered, response_delivered FROM runs WHERE alert_id=?",
            (row["alert_id"],),
        ).fetchone()
        try:
            read_incident(row, cred, access_token)
        except RequestError as error:
            if error.status != 404 or previous is not None:
                raise
            db.execute("INSERT OR REPLACE INTO absent VALUES (?, ?)", (row["alert_id"], row["incident_id"]))
            db.execute("DELETE FROM queued WHERE alert_id=?", (row["alert_id"],))
            db.commit()
            return
        if previous is None:
            body = {
                "alert_summary": (row["title"] + "\n" + (row["description"] or "")[:1000])[:2000],
                "raw_alert": {
                    "alerts": [
                        {
                            "id": row["alert_id"],
                            "title": row["title"],
                            "description": (row["description"] or "")[:1000],
                            "severity": row["severity"],
                            "source": "microsoft_sentinel",
                        }
                    ]
                },
                "tenant_id": tenant,
            }
            db.execute(
                "INSERT INTO runs (alert_id, verdict_event, incident_id, title, run_id) VALUES (?, ?, ?, ?, '')",
                (row["alert_id"], row["verdict_event"], row["incident_id"], row["title"]),
            )
            db.commit()
            launch = http_json(
                "POST", base + "/api/v1/cases/" + row["alert_id"] + "/investigate", headers=agent_headers(tenant, agent_token), body=body
            )
            run_id = str(uuid.UUID(launch["run_id"]))
            db.execute("UPDATE runs SET run_id=? WHERE alert_id=?", (run_id, row["alert_id"]))
            db.commit()
            print("investigation launched alert=" + row["alert_id"] + " run=" + run_id, flush=True)
            return
        run_id = previous[4]
        if not run_id:
            raise RuntimeError("investigation launch outcome unknown; reconcile before retrying")
        run = http_json("GET", base + "/api/v1/investigations/" + run_id, headers=agent_headers(tenant, agent_token))
        if run["status"] == "running":
            return
        desired = labels_for(run)
        desired.add(verdict_label(row))
        write_comment(row, cred, access_token, run, run_id)
        write_labels(row, cred, access_token, desired)
        db.execute(
            "UPDATE runs SET delivered=1, response_delivered=1, delivered_at=CURRENT_TIMESTAMP WHERE alert_id=?",
            (row["alert_id"],),
        )
        db.execute("DELETE FROM queued WHERE alert_id=?", (row["alert_id"],))
        db.commit()
        print("labels and recommendations confirmed alert=" + row["alert_id"] + " run=" + run_id, flush=True)


BRIDGE_ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    RuntimeError,
    sqlite3.Error,
    subprocess.SubprocessError,
    json.JSONDecodeError,
)


def run_loop():
    next_cleanup = time.monotonic()
    while True:
        start = time.monotonic()
        cleanup = start >= next_cleanup
        try:
            main(cleanup=cleanup)
        except BRIDGE_ERRORS as error:
            print(f"Sentinel bridge poll failed: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        else:
            if cleanup:
                next_cleanup = start + 86400
        time.sleep(max(0, 60 - (time.monotonic() - start)))


if __name__ == "__main__":
    try:
        if len(sys.argv) == 2 and sys.argv[1] == "--loop":
            run_loop()
        elif len(sys.argv) == 1:
            main()
        else:
            raise ValueError("usage: sentinel.py [--loop]")
    except BRIDGE_ERRORS as error:
        print(f"Sentinel bridge failed: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)

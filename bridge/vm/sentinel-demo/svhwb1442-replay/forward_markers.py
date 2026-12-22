#!/usr/bin/env python3
"""Mark verified replay verdicts for native Sentinel-to-Logic-App forwarding."""

import datetime as dt
import json
import pathlib
import sqlite3
import sys
import uuid

import verdict_labels as labels

ROOT = pathlib.Path("/etc/aisoc/sentinel-demo/svhwb1442-replay")
READY = "AiSOC-SVHWB1442-Verdict-Forward-Ready"
ELIGIBLE = {"needs_review", "true_positive"}
PER_TICK = 100


def main():
    if dt.datetime.now(dt.UTC) >= labels.DEADLINE:
        raise RuntimeError("forwarding marker deadline passed")
    sources = json.loads(labels.MANIFEST.read_text())
    allowed = set(sources)
    if len(allowed) != 3673 or len(sources) != 3673:
        raise RuntimeError("unexpected source manifest")
    rows = labels.ledger_rows()
    if len(rows) != 3673 or {labels.checked_row(row, allowed) for row in rows} != allowed:
        raise RuntimeError("first-verdict set differs from source manifest")
    expected = {labels.checked_row(row, allowed): row for row in rows if row["verdict"] in ELIGIBLE}
    with sqlite3.connect(ROOT / "verdict_labels.sqlite") as applied, sqlite3.connect(ROOT / "forward_markers.sqlite") as delivered:
        delivered.execute(
            "CREATE TABLE IF NOT EXISTS marked (source_id TEXT PRIMARY KEY, "
            "event_id TEXT NOT NULL, verdict TEXT NOT NULL, at TEXT NOT NULL)"
        )
        recorded = {
            source: (event, verdict) for source, event, verdict in delivered.execute("SELECT source_id, event_id, verdict FROM marked")
        }
        if not recorded.keys() <= expected.keys():
            raise RuntimeError("forward markers contain unapproved sources")
        for source, (event, verdict) in recorded.items():
            row = expected[source]
            if (event, verdict) != (row["event_id"], row["verdict"]):
                raise RuntimeError("first verdict changed after forwarding")
        applied_rows = {
            source: (event, verdict) for source, event, verdict in applied.execute("SELECT source_id, event_id, verdict FROM applied")
        }
        pending = []
        for source, row in expected.items():
            if source not in applied_rows or source in recorded:
                continue
            if applied_rows[source] != (row["event_id"], row["verdict"]):
                raise RuntimeError("verdict label ledger mismatch")
            pending.append((source, row))
        if not pending:
            print("no eligible labels pending", flush=True)
            return
        access_token = labels.token()
        for source, row in pending[:PER_TICK]:
            url = labels.ARM + row["incident_id"] + labels.API
            incident = labels.request("GET", url, access_token)
            props = incident["properties"]
            if (
                incident["name"].lower() != str(uuid.uuid5(labels.NAMESPACE, source))
                or props["title"].rstrip() != row["title"]
                or props["status"] != "New"
            ):
                raise RuntimeError("Incident identity, title or status mismatch")
            names = {item["labelName"] for item in props.get("labels") or []}
            verdict_labels = {name for name in names if name.startswith(labels.LABEL_PREFIX) and name != READY}
            if verdict_labels != {labels.LABEL_PREFIX + row["verdict"]}:
                raise RuntimeError("Sentinel verdict label missing or conflicting")
            if READY not in names:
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
                update["labels"] = (props.get("labels") or []) + [{"labelName": READY}]
                labels.request("PUT", url, access_token, {"properties": update}, incident["etag"])
            readback = labels.request("GET", url, access_token)
            after = {item["labelName"] for item in readback["properties"].get("labels") or []}
            if READY not in after or labels.LABEL_PREFIX + row["verdict"] not in after:
                raise RuntimeError("forward-ready marker not confirmed")
            delivered.execute(
                "INSERT INTO marked VALUES (?, ?, ?, ?)", (source, row["event_id"], row["verdict"], dt.datetime.now(dt.UTC).isoformat())
            )
            delivered.commit()
        print("confirmed", delivered.execute("SELECT count(*) FROM marked").fetchone()[0], "of", len(expected), flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.Error) as error:
        print(f"forward marker failure: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)

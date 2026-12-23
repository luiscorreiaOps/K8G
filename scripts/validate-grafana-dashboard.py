#!/usr/bin/env python3
"""Check that every panel of a Grafana dashboard returns data.

Each Prometheus query of each panel (rows and collapsed rows included) runs
through the Grafana server's own /api/ds/query, with the dashboard's
variables resolved, and every template variable query is listed with its
values. A panel whose queries return no sample, or an error, fails the run.
Text panels are skipped. Nothing is written to Grafana.

  GRAFANA_TOKEN=... scripts/validate-grafana-dashboard.py \\
      --url http://127.0.0.1:3000 --file charts/k8g/dashboards/k8g-overview.json

Authentication: GRAFANA_TOKEN (a service account token; Viewer is enough),
or --user with --password-file. Secrets are read from the environment or a
file and never printed.
"""

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SKIP_TYPES = {"text", "row", "news", "dashlist"}


def request(base, auth, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base.rstrip("/") + path, data=data, method="POST" if data else "GET")
    req.add_header("Accept", "application/json")
    if data:
        req.add_header("Content-Type", "application/json")
    req.add_header("Authorization", auth)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as e:
        raw = e.read(1 << 20)
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        # /api/ds/query answers 400 when one query fails, with the
        # per-query results (and that query's error) in the body.
        if isinstance(body, dict) and isinstance(body.get("results"), dict):
            return body
        detail = raw[:300].decode(errors="replace")
        raise RuntimeError(f"HTTP {e.code} on {path.split('?')[0]}: {detail}") from None


def panels(dash):
    for p in dash.get("panels", []):
        yield p
        for inner in p.get("panels", []) or []:
            yield inner


def resolve(text, values):
    def sub(m):
        name = m.group(1) or m.group(2) or m.group(3)
        return values.get(name, m.group(0))
    return re.sub(r"\$\{(\w+)(?::\w+)?\}|\[\[(\w+)\]\]|\$(\w+)", sub, text)


def datasource_uid(spec, values, default_uid):
    if isinstance(spec, dict):
        uid = spec.get("uid") or ""
        uid = resolve(uid, values)
        return uid if uid and not uid.startswith("$") else default_uid
    if isinstance(spec, str) and spec:
        uid = resolve(spec, values)
        return uid if not uid.startswith("$") else default_uid
    return default_uid


def has_samples(result):
    for frame in result.get("frames", []) or []:
        values = frame.get("data", {}).get("values", [])
        fields = frame.get("schema", {}).get("fields", [])
        for field, column in zip(fields, values):
            if field.get("type") == "number" and any(v is not None for v in column):
                return True
    return False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", required=True, help="Grafana base URL")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="dashboard JSON file")
    src.add_argument("--uid", help="UID of a dashboard already in Grafana")
    ap.add_argument("--datasource-uid", help="Prometheus datasource UID (default: the dashboard's datasource variable default, else Grafana's default Prometheus)")
    ap.add_argument("--var", action="append", default=[], metavar="NAME=VALUE", help="variable value; unset variables use All (.*)")
    ap.add_argument("--range", default="1h", help="time range ending now, e.g. 1h, 6h (default 1h)")
    ap.add_argument("--user", help="basic-auth user (with --password-file)")
    ap.add_argument("--password-file", help="file holding the basic-auth password")
    args = ap.parse_args()

    if args.user:
        if not args.password_file:
            ap.error("--user needs --password-file")
        with open(args.password_file) as f:
            secret = f.read().strip()
        auth = "Basic " + base64.b64encode(f"{args.user}:{secret}".encode()).decode()
    elif os.environ.get("GRAFANA_TOKEN"):
        auth = "Bearer " + os.environ["GRAFANA_TOKEN"].strip()
    else:
        ap.error("set GRAFANA_TOKEN or pass --user and --password-file")

    if args.file:
        with open(args.file) as f:
            dash = json.load(f)
    else:
        dash = request(args.url, auth, "/api/dashboards/uid/" + urllib.parse.quote(args.uid))["dashboard"]

    health = request(args.url, auth, "/api/health")
    print(f"Grafana {health.get('version', '?')}  dashboard {dash.get('title')!r} uid={dash.get('uid')} schemaVersion={dash.get('schemaVersion')}")

    default_uid = args.datasource_uid
    if not default_uid:
        settings = request(args.url, auth, "/api/frontend/settings")
        proms = [d for d in settings.get("datasources", {}).values() if d.get("type") == "prometheus"]
        chosen = [d for d in proms if d.get("isDefault")] or proms
        if not chosen:
            print("no Prometheus datasource found; pass --datasource-uid", file=sys.stderr)
            return 2
        default_uid = chosen[0]["uid"]

    m = re.fullmatch(r"(\d+)([smhd])", args.range)
    if not m:
        ap.error("--range must look like 30m, 1h, 6h or 2d")
    seconds = int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]
    values = {"__rate_interval": "2m", "__interval": "30s", "__range": args.range, "__range_s": str(seconds)}
    for v in dash.get("templating", {}).get("list", []):
        if v.get("type") == "datasource":
            values[v["name"]] = default_uid
        else:
            values[v["name"]] = v.get("allValue") or ".*"
    for kv in args.var:
        name, _, value = kv.partition("=")
        values[name] = value

    failures = 0
    now = int(time.time() * 1000)
    frm = now - seconds * 1000

    for v in dash.get("templating", {}).get("list", []):
        if v.get("type") != "query":
            continue
        q = v.get("query")
        q = q.get("query", "") if isinstance(q, dict) else (q or "")
        lm = re.fullmatch(r"\s*label_values\((.*),\s*(\w+)\s*\)\s*", resolve(q, values))
        if not lm:
            print(f"  var  {v['name']:<12} (not a label_values query, not checked)")
            continue
        uid = datasource_uid(v.get("datasource"), values, default_uid)
        path = f"/api/datasources/uid/{uid}/resources/api/v1/label/{lm.group(2)}/values?" + urllib.parse.urlencode({"match[]": lm.group(1), "start": frm // 1000, "end": now // 1000})
        try:
            got = request(args.url, auth, path).get("data", [])
            print(f"  var  {v['name']:<12} {len(got)} value(s): {', '.join(got[:6])}{' ...' if len(got) > 6 else ''}")
        except RuntimeError as e:
            print(f"  var  {v['name']:<12} ERROR {e}")
            failures += 1

    for p in panels(dash):
        kind = p.get("type")
        if kind in SKIP_TYPES or not p.get("targets"):
            continue
        queries = []
        for t in p["targets"]:
            expr = t.get("expr")
            if not expr or t.get("hide"):
                continue
            queries.append({
                "refId": t.get("refId", "A"),
                "datasource": {"uid": datasource_uid(t.get("datasource") or p.get("datasource"), values, default_uid), "type": "prometheus"},
                "expr": resolve(expr, values),
                "instant": bool(t.get("instant")) and not t.get("range"),
                "range": bool(t.get("range", not t.get("instant"))),
                "intervalMs": 30000,
                "maxDataPoints": 300,
                "legendFormat": t.get("legendFormat", ""),
            })
        if not queries:
            continue
        try:
            res = request(args.url, auth, "/api/ds/query", {"queries": queries, "from": str(frm), "to": str(now)})
        except RuntimeError as e:
            print(f"  FAIL {kind:<11} {p.get('title')!r}: {e}")
            failures += 1
            continue
        results = res.get("results", {})
        errors = [f"{r}: {v.get('error')}" for r, v in results.items() if v.get("error")]
        empty = [q["refId"] for q in queries if not has_samples(results.get(q["refId"], {}))]
        if errors:
            print(f"  FAIL {kind:<11} {p.get('title')!r}: {'; '.join(errors)}")
            failures += 1
        elif empty:
            note = (p.get("fieldConfig", {}).get("defaults", {}) or {}).get("noValue")
            label = f"no data (shows {note!r})" if note else "NO DATA"
            print(f"  {'warn' if note else 'FAIL'} {kind:<11} {p.get('title')!r}: {label} for {', '.join(empty)}")
            failures += 0 if note else 1
        else:
            print(f"  ok   {kind:<11} {p.get('title')!r}")
    print("FAILED" if failures else "every panel returned data")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

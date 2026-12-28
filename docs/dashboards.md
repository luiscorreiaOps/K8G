# Grafana dashboard

`charts/k8g/dashboards/k8g-overview.json` is a Grafana dashboard for the
metrics `k8g metrics-serve` exposes. It works on Grafana 12 and 13 with any
Prometheus-compatible datasource (Prometheus, Mimir, Thanos, Cortex). It
needs nothing but K8G's own metrics, so every panel has data as soon as one
instance is scraped.

| | |
|---|---|
| Title | `Overview` |
| Folder | `K8G` (chart annotation `grafana_folder: K8G`) |
| UID | `sre-k8g` |
| Tags | `cat:layer`, `cat:sre`, `layer:sre`, `k8g`, `diagnostics` |

## Panels

| Row | Panel | Answers |
|---|---|---|
| top | Scan coverage | Was every resource list of the latest scan read completely? |
| top | Oldest scan | Is any instance no longer refreshing? |
| top | Critical findings, Warnings, Incidents | How much is wrong right now? |
| top | Objects read | How much did the scans see? |
| Findings | Findings by severity | Is it getting better or worse? |
| Findings | Top rules | Which problems dominate? |
| Incidents and rules | Incidents by severity, Findings by rule | How many things to fix, and of which kind? |
| Collection | Coverage entries, Scan duration, Objects read | Can the scans be trusted, and are they near their timeout? |
| Instances | K8G instances | Per instance: version, scrape, coverage, data age, duration, objects, findings |

Each panel has a one-line description (the `(i)` next to its title), and an
About panel at the bottom links back to this repository. Panels that can
legitimately have no series, such as Top rules on a clean cluster, show a
text ("No findings") instead of an empty box.

## Metrics

All are gauges describing the instance's most recent scan. Labels are
categorical: no resource name or namespace becomes a label.

| Metric | Labels | Value |
|---|---|---|
| `k8g_findings` | `severity` | findings, every severity always present (0 included) |
| `k8g_incidents` | `severity` | incidents, every severity always present |
| `k8g_findings_by_rule` | `rule`, `severity` | findings per rule; at most 100 series, the rest summed as `rule="other"` |
| `k8g_coverage_entries` | `status` | resource lists by `complete`, `partial`, `unavailable` |
| `k8g_scan_complete` | | 1 when every list was complete, else 0 |
| `k8g_scan_objects` | | objects read |
| `k8g_scan_timestamp_seconds` | | when the scan finished (Unix time) |
| `k8g_scan_duration_seconds` | | collection and analysis time |
| `k8g_build_info` | `version` | 1 |

## Variables

`datasource`, `cluster`, `namespace` and `job`. `namespace` is where the K8G
instance runs (the label the scrape adds), not the scanned scope. `All`
matches series without the label too, so a setup with no `cluster` label
needs no change.

## Install

With the chart (Grafana's dashboard sidecar picks up the ConfigMap):

```bash
helm upgrade --install k8g-metrics charts/k8g -n <namespace> \
  --set mode=metrics --set metrics.existingSecret=k8g-metrics-token \
  --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true \
  --set metrics.grafanaDashboard.enabled=true
```

Without the chart, import the JSON file in Grafana (Dashboards, New,
Import) and choose the Prometheus datasource in the `Data source` variable.

## Check that every panel has data

`scripts/validate-grafana-dashboard.py` runs each query of each panel through
your Grafana and reports panels without data or with errors. It only reads.

```bash
GRAFANA_TOKEN=<viewer service account token> \
  scripts/validate-grafana-dashboard.py --url https://grafana.example.com --uid sre-k8g
```

`--file` checks a dashboard file that is not imported yet, `--var job=...`
narrows a variable, and `--user` with `--password-file` uses basic auth.
`TestDashboardUsesOnlyServedMetrics` (`internal/metrics`) fails when the
dashboard queries a metric the exporter does not serve.

# Real server metrics (Prometheus)

Nazar reads CPU, memory, disk, load, uptime and reachability of servers from **Prometheus**, which
scrapes **node_exporter** (both Apache 2.0, run as separate containers; no code is vendored).

## Start

```bash
# .env
PROMETHEUS_URL=http://prometheus:9090
PROMETHEUS_ORGS=your-org-slug        # comma-separated; only these organizations see the metrics
docker compose --env-file .env -f infra/docker/compose.yaml --profile metrics up -d
```

The `nazar-host` job watches the machine Nazar runs on (on WSL2 that is the WSL virtual machine).
To watch other servers, install node_exporter on them (port 9100, reachable only from the Nazar host)
and add them under `servers` in `infra/prometheus/prometheus.yml`, with a `name` label; then
`docker compose … restart prometheus`.

## What Nazar shows

*Tizimlar holati* and *Tizimlarni boshqarish* show a **Servers · real metrics** table:

| State | When |
|---|---|
| Sog‘lom / Healthy | answers, all values below the limits |
| Ogohlantirish / Warning | CPU ≥ 85 %, RAM ≥ 90 % or disk ≥ 85 % |
| Kritik / Critical | disk ≥ 95 % or RAM ≥ 97 % |
| Javob bermayapti / Down | Prometheus cannot scrape the server |

Every state has a word and a symbol, not only a colour. A missing value says "ma’lumot yo‘q".
When Prometheus is not configured, not shared with the organization or not answering, the page says
so instead of showing numbers.

## Security

- The Prometheus address comes only from the server environment, never from a request (no SSRF).
- Prometheus and node_exporter publish no host ports; only the API joins their network.
- node_exporter mounts `/proc`, `/sys` and `/` read-only to read usage; it drops all capabilities.

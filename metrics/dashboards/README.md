# quic-go Prometheus / Grafana Local Development Setup

This [example dashboard](./quic-go.json) comes from upstream quic-go. It queries `quicgo_*` metrics. quicquic-go supplies the dashboard and scrape configuration but ships no Prometheus collectors. Register compatible collectors in your application.

## Expose and check the metrics

[Prometheus](./prometheus.yml) scrapes `http://host.docker.internal:5001/prometheus` every 15 seconds. The container must be able to resolve that hostname and reach the listener. If your Docker setup cannot reach a host loopback listener, configure a reachable private address and matching scrape target. Adjust the listener, the check URL below and the scrape target together.

Register the collectors with the default Prometheus registry before using this example. The handler serves the registered metrics.

```go
import "github.com/prometheus/client_golang/prometheus/promhttp"

go func() {
    mux := http.NewServeMux()
    mux.Handle("/prometheus", promhttp.Handler())
    log.Fatal(http.ListenAndServe("localhost:5001", mux))
}()
```

Generate QUIC traffic and inspect the samples the application exposes.

```sh
curl -fsS http://localhost:5001/prometheus | grep '^quicgo_'
```

Before starting the stack, compare the exact names and grouping labels for the panels you need. Connection counters alone cover only part of the dashboard. Some collectors emit a series only after the corresponding event, such as a rejection or a dropped packet. Check the collector definitions if a series is missing.

| Metric names | Grouping labels |
| --- | --- |
| `quicgo_connections_started_total` | `dir` |
| `quicgo_connections_closed_total` | `dir`, `reason` |
| `quicgo_server_received_packets_dropped_total`, `quicgo_server_connections_rejected_total` | `reason` |
| `quicgo_handshake_duration_seconds_bucket`, `quicgo_connection_duration_seconds_bucket` | `le` |
| `quicgo_packets_received_total`, `quicgo_packets_sent_total` | `type` |

The **Currently Active Connections** panel subtracts closes from starts by direction. Each `dir` value must appear on both counters for that direction to show up. If the collector creates a close series on demand, the direction can remain absent until its first close. A zero-valued close series also supplies the match.

## Start the dashboard stack

Run this command from the directory containing [docker-compose.yml](./docker-compose.yml).

```sh
docker compose up
```

Open [Grafana](http://localhost:3000) and select the provisioned Prometheus data source in Explore. Prometheus retains data across restarts. Use instant queries at the current time and check the sample timestamps to distinguish new scrapes from stored data.

1. Query `up{job="quic-go"}`. For the configured instance, require a value of `1`. Run `timestamp(up{job="quic-go"})` and check that the returned Unix time in seconds is later than this startup.
2. Pick a metric you saw at the application endpoint. For example, if you saw packet counters, query `timestamp(quicgo_packets_received_total{job="quic-go"})`. Confirm a sample after startup for the same instance. Generate more traffic if needed.
3. Import [quic-go.json](./quic-go.json) and select that instance.

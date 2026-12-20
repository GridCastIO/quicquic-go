# quic-go Prometheus / Grafana Local Development Setup

This [example dashboard](./quic-go.json) comes from upstream quic-go. It queries `quicgo_*` metrics. This repository supplies the dashboard and scrape configuration. Your application must supply compatible collectors and register them with Prometheus. The [upstream metrics guide](https://quic-go.net/docs/quic/metrics/) describes upstream instrumentation.

## Expose and check the metrics

[Prometheus](./prometheus.yml) scrapes `http://host.docker.internal:5001/prometheus` every 15 seconds. The container must be able to resolve that hostname and reach the listener. If your Docker setup cannot reach a host loopback listener, configure a reachable private address and matching scrape target. Adjust the listener, the check URL below and the scrape target together.

Register the collectors with the default Prometheus registry before using this example. The handler serves the registered metrics.

```go
import "github.com/prometheus/client_golang/prometheus/promhttp"

go func() {
    http.Handle("/prometheus", promhttp.Handler())
    log.Fatal(http.ListenAndServe("localhost:5001", nil))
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

## Start the dashboard stack

Run this command from the directory containing [docker-compose.yml](./docker-compose.yml).

```sh
docker compose up
```

Open [Grafana](http://localhost:3000), select the provisioned Prometheus data source in Explore and query `quicgo_connections_started_total`. Samples confirm that Prometheus can scrape that series. Import [quic-go.json](./quic-go.json).

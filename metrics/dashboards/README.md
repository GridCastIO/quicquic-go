# quic-go Prometheus / Grafana Local Development Setup

This [example dashboard](./quic-go.json) comes from upstream quic-go. It queries `quicgo_*` metrics. This repository supplies the dashboard and scrape configuration. Your application must supply compatible collectors and register them with Prometheus. The [upstream metrics guide](https://quic-go.net/docs/quic/metrics/) describes upstream instrumentation.

## Expose and check the metrics

Register the collectors with the default Prometheus registry before using this example. The handler serves the registered metrics.

```go
import "github.com/prometheus/client_golang/prometheus/promhttp"

go func() {
    http.Handle("/prometheus", promhttp.Handler())
    log.Fatal(http.ListenAndServe("localhost:5001", nil))
}()
```

Generate some QUIC traffic, then check for counters used by the dashboard.

```sh
curl -fsS http://localhost:5001/prometheus | grep -E '^quicgo_connections_(started|closed)_total'
```

If the counters are missing, check the collector registration and metric names before importing the dashboard.

## Start the dashboard stack

[Prometheus](./prometheus.yml) scrapes `http://host.docker.internal:5001/prometheus` every 15 seconds. The container must be able to resolve that hostname and reach the listener. If your Docker setup cannot reach a host loopback listener, configure a reachable private address and matching scrape target.

Run this command from the directory containing [docker-compose.yml](./docker-compose.yml).

```sh
docker compose up
```

Open [Grafana](http://localhost:3000), select the provisioned Prometheus data source in Explore and query `quicgo_connections_started_total`. Once you see samples, import [quic-go.json](./quic-go.json).

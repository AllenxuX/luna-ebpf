# TCP quality and peer diagnostics

TCP collection is off by default. To enable it with Compose, place the published
`tcp-peers.example.yaml` next to `docker-compose.yaml` (from source, copy it from
`configs/`). Append this entry to the existing service volumes, keeping the other mounts.

```yaml
      - ./tcp-peers.example.yaml:/etc/luna-ebpf/config.yaml:ro
```

Run `docker compose up -d --force-recreate` and check
`curl -fsS http://127.0.0.1:9808/metrics | grep '^luna_exporter_tcp_'`.
Import the TCP dashboard, select Prometheus and set the job selector in the alert rules.
Protect the scrape endpoint. Peer IP addresses can reveal sensitive network information.

| Scope | Meaning |
|---|---|
| luna_container_tcp_* | Container TCP measurements by configured service port and peer group |
| luna_container_tcp_peer_* | Same observations with the additional peer_ip label. Do not add to the aggregate |
| luna_netns_tcp_* | Shared namespace statistics, including other users of the same namespace |
| luna_exporter_tcp_* | Component availability, limits, sampling time, errors and queue loss |

Set `peer_ip: false` to suppress IP series. Filter by exact container names or full IDs
and by service ports (first configured match at either end). Optional `peer_groups`
maps names to CIDR lists with longest-prefix matching. NAT may merge peers.
`max_peers` limits active container/port/group/IP combinations across the exporter.
At capacity new observations increment `luna_exporter_tcp_peer_limited_total` without
affecting aggregates. Set `peer_ttl` to at least two sample intervals. Expired series
restart from zero. Churn can still increase historical cardinality.

### Which peers are affected?

```promql
topk(10, rate(luna_container_tcp_peer_retrans_events_total[5m]))
```

```promql
luna_container_tcp_peer_zero_window_blocked_connections > 0
```

A blocked socket has unsent data and a zero advertised receive window. Check
`notsent_bytes` and `rwnd_limited_seconds_total` alongside receiver health.
Short windows and short connections can escape sampling. Missing TCP_INFO fields
suppress corresponding metrics. Segment and byte deltas require consecutive samples
of the same socket. Retransmission counts cannot establish end-to-end loss.

Event probes require compatible BTF and attach permissions. Timer classification
matches the same socket and CPU inside tcp_retransmit_timer with a 100 ms guard.
Timeout events are a subset of retransmissions. Missed probes can affect classification.
Drop reasons cover only local socket-associated TCP discards. Check
`luna_exporter_tcp_collector_up` for each component. Inode fallback on older systems
can miss sockets between scans.

### Reproduce the multi-peer test

On a disposable Linux Docker host with the release image loaded, Go, Python 3.9+,
iproute2, nsenter, netem and a local Alpine image, run as root from source:

```sh
TEST_IMAGE=alpine:3.21 python3 scripts/test-peers.py
```

The fixture runs three readers against one Docker sender. It compares targeted
queue drops with tc, pauses one reader and checks window recovery and peer expiry.
Traffic shaping is confined to a private test network namespace.

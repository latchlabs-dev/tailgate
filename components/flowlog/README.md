# Private virtual flow logs

This optional component runs separately from the controller. It leaves Headscale logtail disabled. The stock v1.104.7 [network logger](https://github.com/tailscale/tailscale/blob/v1.104.7/wgengine/netlog/netlog.go) constructs a logger without BaseURL. [Logtail](https://github.com/tailscale/tailscale/blob/v1.104.7/logtail/logtail.go) defaults to log.tailscale.com in that case. Setting TS_LOG_TARGET for diagnostics does not change this path. Do not enable upstream audit capabilities or intercept vendor TLS.

The Linux companion uses the upstream netlogtype.Message and logtail.UploadLogs packages. It sends five-second batches directly to a private TLS 1.3 collector using the tailtraffic collection, including native zstd compression. The collector also accepts the upstream streaming logger. It authenticates the primary stream ID. An optional copyId is ignored. It does not replicate logs or serve queries.

## Coverage

- A Linux kernel TUN in the observer's network namespace is required. No userspace-only client, mobile or macOS capture. No change to tailscaled or Headscale.
- Only unfragmented IPv4 TCP and UDP with standard IP headers between the configured local address and mesh prefix. No exit destinations, physical endpoints, ACL decisions or payload storage. No IPv6 or routed subnet accounting. The kernel socket filter returns up to 24 bytes. Collector TCP traffic is excluded.
- Each JSON line reports one observer. In virtualTraffic, src is **always local**, dst is the peer. txBytes and rxBytes count IP bytes. A five-second record does not prove successful login, which side initiated, or that a connection completed. Do not sum reports from both ends as separate transfers.
- Best effort. A window holds at most 4,096 distinct tuples. The observer queues two windows in memory and discards unsent batches on failure. Kernel drops, restarts and offload can affect counts. No durable replay, deduplication or tamper-proof accounting. Treat the result as sensitive telemetry.

## Build and verify

Use the pinned Go 1.27.4 on PATH. The ARM64 Docker test uses a scratch image, an isolated network namespace, a synthetic TUN and temporary TLS credentials. It exercises both directions and reads back the stored record. Never run the opt-in TUN test in a host network namespace.

```sh
export GOTOOLCHAIN=local
go mod verify
go vet ./...
go test -race ./...
./test-linux.sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o ../../.cache/flowlog-linux-arm64 .
```

Direct module archives are pinned by go.mod and go.sum. Source dates and SHA-256 of the verified module archives follow.

| Source | UTC | SHA-256 |
|---|---|---|
| [tailscale.com v1.104.7](https://github.com/tailscale/tailscale/tree/v1.104.7) | 2026-11-12T18:22:32Z | 28eea2f93d5cf492e3b16c2bd6f36cfa9956981f1f583fb4ffdda51cf54c4765 |
| [compress v1.20.0](https://github.com/klauspost/compress/tree/v1.20.0) | 2026-09-02T12:08:18Z | a04654d049a3caf33bcb60ee45efd8ccecabb93eb8be88045ed0003b0ecb5773 |
| [x/sys v0.49.0](https://go.googlesource.com/sys/+/refs/tags/v0.49.0) | 2026-10-06T18:35:47Z | e73a06591ca0d7016ce3ccb45c36a8ed7128468aecc1a357f94d815c760c6b31 |

## Configuration

Illustrative private overlay addresses below. Assign each observer a unique 32-byte cryptographically random secret from the deployment secret manager. PrivateID is its lowercase hexadecimal encoding. The Streams key is the lowercase hexadecimal SHA-256 of the **raw 32 bytes**. Use a stable node ID from the controller. Keep both config files and the TLS key mode 0600 outside the checkout. Never log request URLs, which contain bearer credentials.

Run `flowlog collect /etc/flowlog/collector.json` as a dedicated unprivileged user. Use a certificate with an IP SAN matching Endpoint. Limit ingress to authorized nodes on the intended mesh interface with policy and host firewall rules. Bind only to loopback or the exact collector mesh address. The receiver also checks non-loopback source IP against Local. No reverse proxy or NAT.

```json
{
  "Endpoint": "100.100.1.10:8443",
  "Certificate": "/etc/flowlog/server.pem",
  "TLSKey": "/etc/flowlog/server.key",
  "Output": "/var/lib/flowlog/flows.jsonl",
  "Streams": {
    "<stream digest>": {"Node":"n42","Local":"100.100.1.1","Mesh":"100.100.1.0/24"}
  }
}
```

Run `flowlog observe /etc/flowlog/observer.json` with only CAP_NET_RAW in the intended namespace, after the TUN is up. Certificate contains only the private trust anchor or self-signed collector certificate. Proxies and redirects are disabled. Restart after address, interface or credential changes. Revoke by removing the stream from the collector and restarting it.

```json
{
  "Endpoint": "100.100.1.10:8443",
  "Certificate": "/etc/flowlog/collector-ca.pem",
  "Interface": "tailscale0",
  "Reporter": {"Node":"n42","Local":"100.100.1.1","Mesh":"100.100.1.0/24"},
  "PrivateID": "<stream secret>"
}
```

Use a dedicated 0700 output directory with one writer. Rotate by renaming the output file and expire old files according to the approved retention policy. The receiver reopens on each batch and returns 503 above 1 GiB per file. Monitor disk usage, errors and arrival of known test traffic. Check the expected peer, port and direction from a controlled request before relying on a deployment. Stop the observer first during rollback, then remove the receiver and scoped access.

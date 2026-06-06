# Lazy Config Acceptor Bench

Local TLS handshake benchmark harness for TCP/rustls with
`tokio_rustls::LazyConfigAcceptor`.

The benchmark stays narrow:

- no HTTP layer
- no request/response cycle
- no client authentication
- one `localhost` certificate
- session resumption and 0-RTT are disabled
- TCP connect time is excluded from the measured client TLS handshake time

## Modes

`single-config` uses tokio-rustls' normal `TlsAcceptor` path.

`lazy-selected` waits for `LazyConfigAcceptor`, inspects the rustls
`ClientHello`, and selects a prebuilt `Arc<ServerConfig>`.

Example local 1000-sample run:

| provider | selector | path | mean |
| --- | --- | --- | ---: |
| `aws-lc` (PQ) | no | `single-config` | 250 us |
| `aws-lc` (PQ) | yes | `lazy-selected` | 250 us |
| `ring` | no | `single-config` | 223 us |
| `ring` | yes | `lazy-selected` | 234 us |

## Run

```bash
bash scripts/run-smoke.sh
```

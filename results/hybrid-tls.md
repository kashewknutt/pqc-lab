# Hybrid TLS 1.3 on loopback

This run used Go 1.27.5 on an Apple M5 with macOS 26.4.1 (arm64). See the [50 raw handshake samples](hybrid-tls-apple-m5.json) from the same run as the dashboard screenshot.

| Measurement | X25519 | X25519 + ML-KEM-768 |
| --- | ---: | ---: |
| Median latency | 3.80 ms | 3.99 ms |
| Latency range | 3.73–4.43 ms | 3.93–4.34 ms |
| Client to server | 315 B | 1,499 B |
| Server to client | 1,676 B | 2,764 B |
| Total TLS bytes | 1,991 B | 4,263 B |

The hybrid handshake sent 2,272 additional bytes, split into 1,184 client bytes and 1,088 server bytes. Those increments match the ML-KEM-768 public-key and ciphertext sizes. The latency ranges overlap and describe a single loopback run. [NIST FIPS 203, Table 3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf#page=48)

## Reproduce

Run `go run ./cmd/lab-web`, open [the Hybrid TLS panel](http://127.0.0.1:8765/#hybrid), and choose **Run TLS comparison**.

Each run generates one self-signed, locally trusted RSA-3072 certificate for server authentication and reuses it across both groups. It alternates the group order and opens 25 fresh TCP connections per group. Every connection verifies the certificate and checks the negotiated group on both endpoints. The timer covers both TLS handshakes after TCP setup. Byte counts are successful writes of TLS records in each direction. The run uses no TLS session resumption or application data. [Go TLS connection state](https://pkg.go.dev/crypto/tls@go1.27.5#ConnectionState)

## Blog caption

One RSA certificate authenticated both TLS 1.3 handshakes. Adding ML-KEM-768 to X25519 increased the measured exchange from 1,991 to 4,263 TLS bytes across 25 fresh connections per group on loopback.

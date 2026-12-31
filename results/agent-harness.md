# Agent harness on loopback

This is one suite run from `POST /api/agent`, recorded on December 31, 2026 on an Apple M5 running macOS 26.4.1 (25E253), darwin/arm64, with Go 1.27.5. The dashboard panel was added after this recording, so this note still describes the API suite rather than a browser run. See the [raw suite JSON](agent-harness-apple-m5.json).

| Measurement | X25519 | X25519 + ML-KEM-768 |
| --- | ---: | ---: |
| Task completed | yes | yes |
| Channel verified | yes | yes |
| Tool calls | 5 | 5 |
| Session latency | 11.43 ms | 11.01 ms |
| Client → server TLS bytes | 1,720 B | 7,640 B |
| Server → client TLS bytes | 8,560 B | 14,000 B |
| Total TLS bytes | 10,280 B | 21,640 B |

The hybrid session wrote 11,360 more TLS bytes across the same five tool calls: 5,920 extra client bytes and 5,440 extra server bytes. That is 1,184 and 1,088 bytes per call, matching the ML-KEM-768 public-key and ciphertext sizes. The two session times come from one loopback run and should not be read as a latency ranking.

| Stored transcript | ML-KEM-768 wrap | RSA-3072 / OAEP wrap |
| --- | ---: | ---: |
| Envelope size | 1,506 B | 802 B |
| Opened to the recorded transcript | yes | yes |

The ML-KEM envelope is 704 bytes larger. That difference is the ML-KEM ciphertext (1,088 B) minus the RSA-OAEP ciphertext (384 B). Both wraps use the same AES-GCM transcript body.

| Case | Result |
| --- | --- |
| Classical happy path | Pass. Verified X25519 channel, task completed. |
| Hybrid happy path | Pass. Verified X25519MLKEM768 channel, task completed. |
| Hybrid-required policy | Pass. Classical session was verified, then refused. Task stayed incomplete. Reason: policy requires hybrid group. |
| Untrusted certificate | Pass. Verification failed and the task stayed incomplete. Reason: channel verification failed. |
| Transcript envelope | Pass. Both envelopes opened to the recorded transcript. |
| Log hygiene | Pass. The recorded log contains lengths and check results, and it does not contain private-key or shared-secret bytes. |

Score: 6 of 6.

## Reproduce

Start the local server with the pinned toolchain, then post once to the suite endpoint:

```sh
go run ./cmd/lab-web
```

```sh
curl -sS -X POST http://127.0.0.1:8765/api/agent
```

Open [the Agent harness panel](http://127.0.0.1:8765/#agent) and choose **Run agent evaluation** to rerun the suite in the dashboard. `go test ./cmd/lab-web -run 'Agent|Hybrid|Untrusted|Transcript|LogHygiene'` checks the same suite. A dashboard screenshot is still pending.

The suite uses a scripted agent and a fixed status payload. Happy-path sessions share one locally trusted RSA-3072 certificate, open five fresh TLS 1.3 connections, and do not resume sessions. The hybrid-required case uses that same certificate on X25519 and refuses the tool result because the negotiated group is not X25519MLKEM768. The untrusted case presents a different certificate that the agent does not trust. RSA still authenticates the tool server. The timer covers the session after TCP setup, including handshake and the short status exchange. Byte counts are successful TLS writes in each direction. Secret bytes stay out of the JSON log.

## Limits

Loopback only, one host, one suite run, and no live model. This does not estimate wide-area latency or claim that the two groups have equivalent security properties.

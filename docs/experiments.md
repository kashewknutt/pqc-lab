# Key establishment experiments

## Classical and post-quantum comparison

Run `go run ./cmd/lab-web`, open [the lab](http://127.0.0.1:8765), and select **Run comparison**. The experiment asks each approach to establish a 32-byte secret and verifies both copies in memory. It records key generation, sender work, and receiver work for seven fresh exchanges per approach. These are elapsed times from the host running the server.

ML-KEM-768 encapsulates a secret for the receiver. RSA-3072 draws a random secret and transports it with OAEP using SHA-256. The public-key byte counts describe the encodings used in this lab, raw ML-KEM and PKCS #1 DER for RSA. Serialization, parsing, networking, and certificate checks are outside the timed stages. Use the numbers to discuss application costs and repeatability on the same host. The comparison makes no claim that the two schemes have equivalent security properties. [Go ML-KEM API](https://pkg.go.dev/crypto/mlkem) · [Go RSA API](https://pkg.go.dev/crypto/rsa) · [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

### Example run on Apple M5

| Measurement | ML-KEM-768 | RSA-3072 with OAEP |
| --- | ---: | ---: |
| Key generation median | 59.8 µs | 221.2 ms |
| Sender median | 45.4 µs | 111.8 µs |
| Receiver median | 61.6 µs | 3.3 ms |
| Serialized public key | 1,184 B | 398 B |
| Ciphertext sent | 1,088 B | 384 B |

All 14 exchanges matched with Go 1.27.5 on macOS arm64. This is one UI run. Key-generation latency varies with the random keys and host load.

The [hybrid TLS report](../results/hybrid-tls.md) records the follow-up comparison alongside its raw samples.

## Agent harness

Run `go run ./cmd/lab-web`, open [the Agent harness panel](http://127.0.0.1:8765/#agent), and choose **Run agent evaluation**. The suite uses a scripted agent, a fixed status payload, and five fresh loopback TLS 1.3 calls per happy path. It scores whether the task completed separately from whether the channel was verified and the negotiated group matched policy. It also wraps the recorded transcript with ML-KEM-768 and with RSA-3072/OAEP, then checks that the log contains lengths and check results rather than key material. RSA still authenticates the tool server. [Agent harness report](../results/agent-harness.md)

### Suite run on Apple M5

Recorded from the API on December 31, 2026 with Go 1.27.5 on macOS arm64. This is not a browser run.

| Measurement | X25519 | X25519 + ML-KEM-768 |
| --- | ---: | ---: |
| Task completed | yes | yes |
| Channel verified | yes | yes |
| Tool calls | 5 | 5 |
| Session latency | 11.43 ms | 11.01 ms |
| Total TLS bytes | 10,280 B | 21,640 B |

The hybrid session wrote 11,360 additional TLS bytes. The stored transcript wrapped to 1,506 bytes with ML-KEM-768 and 802 bytes with RSA-3072/OAEP, and both envelopes opened to the same transcript. The hybrid-required policy refused a verified classical session, and an untrusted certificate left the task incomplete. The suite passed 6 of 6 checks. Session latency is one loopback run.

## Milestones

| Milestone | Deliverable | Acceptance criteria |
| --- | --- | --- |
| Interactive measurements | Local browser lab and screenshot | Run seven verified exchanges per approach. Show measured stage times, two wire sizes, sample count, and runtime environment. |
| Hybrid TLS | Loopback comparison of TLS 1.3 using X25519 and X25519MLKEM768 | Reuse the same verified certificate, disable resumption, confirm the negotiated group, repeat the handshakes, and publish latency and bytes with environment details. [Go TLS API](https://pkg.go.dev/crypto/tls#ConnectionState) |
| RSA and PQC migration | TLS authentication and key establishment walkthrough | Hold an RSA signing certificate fixed across both TLS groups. Show how RSA authenticates the server while the negotiated group establishes the key. Record the distinct role of each primitive in a short sequence diagram. |
| Lattice math | Reproducible toy experiment with interactive arithmetic | Use a small seeded experiment. Vary the modulus, error, and sample count. For tiny inputs, enumerate secret candidates and report how many fit the stated error bound. Describe what the toy borrows from Learning With Errors. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| Agent harness | Local suite over loopback TLS, with a later dashboard panel | Run five verified tool calls per group. Record task completion, channel verification, negotiated group, session latency, and TLS bytes. Refuse a classical session when policy requires the hybrid group, and refuse an untrusted certificate. Wrap the transcript with ML-KEM-768 and RSA-3072/OAEP and confirm both open. Keep secret bytes out of the log. |

## Blog draft from Rajat’s perspective

> I wanted to turn my first post-quantum experiment into a comparison I could run and explain. I chose a concrete question for the lab. What does it take to get the same 32-byte secret to both sides using RSA-OAEP and ML-KEM? With Codex’s help, I put both experiments behind one button and measured key generation, sender work, and receiver work separately. That made it easier to see how wire size and compute time tell different stories.

Follow that opening with your own run. Pull one timing and one byte count from the screenshot, then explain which stage each reflects. For the math section, set the modulus to 17 and the noise bound to 2. Move from three samples to five and compare the candidate counts. See the [lattice walkthrough](../results/lattice-toy.md) for the exact progression.

**Suggested title**
What changed when I compared RSA and ML-KEM in Go

**Suggested screenshot caption**
Seven verified exchanges per approach in a local Go lab, with median operation times and the serialized bytes each approach sends.

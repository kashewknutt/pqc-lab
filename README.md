# PQC Lab

A solo, hands-on study of post-quantum cryptography in Go. The first experiment follows an ML-KEM-768 key exchange from public-key bytes to a shared secret, then measures the cost of each operation.

**Scope:** A local, two-party experiment with generated keys. The only values the command prints are byte lengths and the match result.

## Run the lab

Use Go 1.27.5, the patch pinned in `go.mod`.

```sh
go run .
go test -v ./...
```

```text
ML-KEM-768
Public key: 1184 bytes
Ciphertext: 1088 bytes
Shared secret: 32 bytes
Secrets match: true
```

The receiver generates a key pair and gives the sender the serialized public key. The sender parses it, derives a shared secret through encapsulation, and returns the ciphertext. The receiver uses its private key and the ciphertext to derive its copy of the secret. The command checks the two copies in memory.

## Goals

- Explain what each party receives, which bytes are sent, and how both parties derive the same secret.
- Verify valid exchange, malformed inputs, and the byte sizes specified by FIPS 203.
- Publish a versioned result that another developer can reproduce from a fresh checkout.

## Milestone 1 · Run the exchange

- [x] Pin a supported Go patch for local development and CI.
- [x] Build a small command using the standard library’s `crypto/mlkem` package. Generate the receiver’s key, serialize and parse the public key, encapsulate, and decapsulate.
- [x] Report whether the secrets match and show the public key, ciphertext, and secret lengths. Keep secret bytes out of output.
- [x] Document the run command and expected output. Verify it from a fresh checkout.

**Done when** a fresh checkout runs the command and reports matching secrets, a 1,184-byte public key, a 1,088-byte ciphertext, and a 32-byte shared secret.

## Milestone 2 · Release a reproducible experiment

- [x] Test the round trip and exact sizes. Verify that a truncated ciphertext returns an error and a same-length mutation produces a different secret without an error (implicit rejection).
- [x] Run correctness checks in GitHub Actions.
- [x] Benchmark key generation, encapsulation, and decapsulation separately. Keep setup outside the timed sections and repeat each benchmark ten times.
- [x] Publish raw results, a summary of timing and allocations, the exact commands, and the Go version, OS, CPU, and architecture.
- [x] Link the findings and passing CI run from the `v0.1.0` release.

**Done when** a reviewer can start from the tag, run the checks, and reproduce the measurement procedure.

## Reproduce the measurements

```sh
go test -run '^$' -bench . -benchmem -count=10 ./...
```

See the [benchmark report](results/README.md) for the environment, summary, and raw output. See [GitHub Actions](https://github.com/kashewknutt/pqc-lab/actions/workflows/ci.yml) for correctness runs.

## Decisions

Start with one parameter set and Go’s standard library. This keeps setup small and makes room to study the exchange and its failure behavior. The first release covers a local experiment with generated keys. Authentication, application encryption, and deployment are outside its scope.

After reviewing `v0.1.0`, decide whether to compare classical and hybrid key exchange in a separate TLS 1.3 experiment.

## References

- [NIST FIPS 203 · ML-KEM standard](https://csrc.nist.gov/pubs/fips/203/final)
- [Go standard library · crypto/mlkem](https://pkg.go.dev/crypto/mlkem)
- [Go testing · benchmarks](https://pkg.go.dev/testing#hdr-Benchmarks)

## Interactive comparison

Run `go run ./cmd/lab-web` and open [the local lab](http://127.0.0.1:8765). **Run comparison** generates seven fresh exchanges per approach and displays median stage times and serialized byte counts. The lattice panel lets you vary the modulus, noise bound, and sample count, then watch how many two-coordinate secrets fit every observation.

Choose **Run TLS comparison** to measure X25519 and X25519 + ML-KEM-768 with a shared RSA certificate. See the [hybrid TLS report](results/hybrid-tls.md) for the setup and the raw samples.

## Agent harness

Run `go run ./cmd/lab-web`, open [the Agent harness panel](http://127.0.0.1:8765/#agent), and choose **Run agent evaluation**. The suite runs a scripted agent against a loopback tool server and scores task completion separately from channel trust. The same suite is also available as `POST /api/agent`.

One run records, for X25519 and X25519 + ML-KEM-768: whether the task completed, whether the certificate was verified, the negotiated group, five tool calls, session latency, and TLS bytes. It also records transcript envelope sizes for ML-KEM-768 and RSA-3072/OAEP, and pass or fail for the hybrid-required policy, an untrusted certificate, and log hygiene. See the [agent harness report](results/agent-harness.md) for the recorded run and its limits.

See the [experiment roadmap and blog notes](docs/experiments.md) for the comparison method, follow-up milestones, and a suggested narrative.

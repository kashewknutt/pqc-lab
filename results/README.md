# ML-KEM-768 benchmark results

Measured on December 16, 2026 on an Apple M5 running macOS 26.4.1 (25E253), darwin/arm64, with Go 1.27.5.
The [raw output](ml-kem-768-darwin-arm64.txt) includes the full source commit and all ten repetitions.

| Operation | Median ns/op | Range ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: | ---: |
| Key generation | 53,317.0 | 53,142–55,306 | 8,200 | 2 |
| Encapsulation | 41,083.5 | 40,837–50,022 | 1,216 | 2 |
| Decapsulation | 60,192.0 | 59,718–106,461 | 64 | 2 |

Decapsulation had the highest median time and the widest spread on this host. The full range includes one run above 100,000 ns/op. This experiment did not isolate the cause of the variation.

## Method

```sh
go test -run '^$' -bench . -benchmem -count=10 ./...
```

Each benchmark times one standard-library operation. Encapsulation reuses a parsed public key. Decapsulation reuses a receiver key and a valid ciphertext. Key generation includes creating a fresh key on each iteration. Public-key parsing, transport, and authentication are outside the timed measurements.

These numbers describe this machine and toolchain. The command, test cases, and benchmark setup provide the basis for reproducing the experiment.

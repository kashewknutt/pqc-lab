# How many secrets fit noisy modular samples?

Open the [local lattice panel](http://127.0.0.1:8765/#lattice) after running `go run ./cmd/lab-web`. The three controls set the modulus q (5–61), the noise bound B (0 through ⌊q/2⌋), and the number of public samples (0–12). The browser uses fixed seed 42 and generated secret **(2, 3)**. Increasing the sample count keeps the existing samples when the other settings stay fixed.

Each public sample is a vector aᵢ and an observed value bᵢ. The lab computes bᵢ = (aᵢ · s + eᵢ) mod q with an integer error eᵢ between −B and B. It checks all q² possible secrets. For candidate (x, y), compute r = (bᵢ − aᵢ · (x, y)) mod q in [0, q−1]. The candidate fits that sample when min(r, q−r) ≤ B. The grid highlights the candidates that fit every sample.

| Samples | Candidates at q = 17, B = 2 |
| --- | ---: |
| 0 | 289 |
| 1 | 85 |
| 2 | 25 |
| 3 | 8 |
| 4 | 3 |
| 5 | 1 |

With these settings, the fifth sample leaves just the generated secret. The counts describe this seeded two-coordinate toy. ML-KEM uses the related Module Learning With Errors problem at cryptographic parameters. [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

## Blog caption

I started with 289 possible secrets at modulus 17. With errors bounded by ±2, three observations left eight candidates in the grid. Adding two more observations left one.

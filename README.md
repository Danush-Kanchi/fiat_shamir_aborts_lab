# Fiat–Shamir with Aborts — practical experiments
CS666 Cryptography course project • Danush Kanchi and Gagan V

## What we found

We explored a question that a successful verification alone cannot answer. How many times did the signer try before producing that signature? In our [second recorded run](results/summary.json), all 10,000 signatures verified, but only 2,335 succeeded on the first attempt. An abort discards a candidate inside the signing loop. The verifier only sees the final signature.

| Measurement | [Bundled example](example_results/summary.json) | [Second run](results/summary.json) |
|---|---:|---:|
| Verification tests matching expectations | 400/400 | 400/400 |
| Completed signatures | 10,000 | 10,000 |
| Total attempts | 43,270 | 43,311 |
| Discarded candidates | 33,270 | 33,311 |
| Mean attempts per signature | 4.3270 | 4.3311 |

![Distribution of signing attempts and rejection reasons in the bundled example](example_results/rejection_analysis.png)

## How to read the experiment

1. [The Python driver](run.py) prepares the instrumented source, compiles the experiment and turns the raw measurements into tables and plots.
2. [The C harness](src/experiment.c) tests signing and verification. In the first four rows of [functional.csv](results/functional.csv), the original passes and each altered case is rejected. All four rows have `pass=1` because the observed decision matches the expected one.
3. The harness records retries separately. In [attempts.csv](results/attempts.csv), key 1, trial 3 took five attempts. Three candidates failed the response check and one failed the low-bit check. The fifth produced a signature that verified. The counters record totals, so we cannot reconstruct the order of the four failures.
4. We checked that each row accounts for one accepted candidate plus every rejection. Across the second run, 33,311 discarded candidates plus 10,000 accepted candidates give 43,311 attempts. Dividing by 10,000 gives the mean shown above.

To preserve both recorded runs, use `python3 run.py --output my_results`. Running without an output option replaces the files in `results/`.

## Purpose
Demonstrate signing/verification and observe the abort mechanism in an **existing** implementation. This is not a new signature scheme, a cryptographic security proof, or a comparison of security levels.

The original reference implementation is vendored unchanged from [pq-crystals/dilithium](https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be/ref), commit `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be`. Its license and original README are in `vendor/`. The reference still names its mode 2 "Dilithium2"; this pinned version uses ML-DSA-44 parameters and the context-aware signing API. It is not the original 2017 implementation and this experiment is not a FIPS validation. The modern reference is chosen to demonstrate the evolution through ML-DSA, using only one parameter set.

## Run (macOS/Linux)
Prerequisites: Python 3.9+, C compiler (Apple Clang/Xcode Command Line Tools or GCC/Clang), no OpenSSL dependency. The source is already included; downloading or cloning GitHub is not required.

On macOS, if `cc --version` fails, run `xcode-select --install` first. Unzip the archive and from Terminal:

```bash
cd fiat_shamir_aborts_lab
python3 run.py
```

For plots, install matplotlib in an isolated environment if it is not present:
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install matplotlib
python run.py
```
All CSV/JSON results work without matplotlib. To skip plots, use `python3 run.py --no-plot`.

Default experiment: 10 fresh signing keys, 1,000 signatures per key (10,000 total), and 10 functional trials per key. The code uses the reference's randomized signing mode and OS randomness; individual measurements differ from run to run. The methodology is repeatable; results are not seeded to reproduce identical random draws. The signing context is fixed to `CS666` and the messages include key/trial identifiers.

Quick smoke check:
```bash
python3 run.py --keys 2 --signatures-per-key 20 --functional-per-key 2 --output smoke_results
```
Do not use the smoke run as the full experiment. The default run writes `results/`, preserving the actual bundled `example_results/`.

## What is reused vs. what is added?

| Reused unchanged | Added for this project |
|---|---|
| Key generation, polynomial arithmetic, SHAKE, masking and challenge generation, signing/verification, all rejection conditions | A Python build/analysis driver, a C experiment harness and four rejection counters plus attempt counter |
| Public-key compression, hints, packing, OS randomness | CSV logs, summary statistics, visualization, byte-equivalence validation |

`vendor/ref/sign.c` stays byte-for-byte original. The driver verifies its SHA-256, then generates `build/sign_instrumented.c` with counter increments only. See `instrumentation.diff` for the exact instrumentation changes. Every entry into the existing `rej:` loop counts as an attempt. The first failed check is counted before the original jump to `rej`. No threshold, check order, arithmetic, sampling method or output encoding is changed. Counter reset occurs before the loop so each row describes one signing invocation.

## Experiment 1 — functional correctness
For each of 100 distinct message/signature pairs (10 per key), compare:
1. Original message, original signature, correct public key → accept.
2. Flip one bit of message byte 0, retain signature and public key → reject.
3. Flip one bit of signature byte 0, retain message and public key → reject.
4. Use a different independently generated public key → reject.

The harness stops if any outcome is unexpected. It additionally compares the instrumented signer against the pristine reference signer with identical keys, messages, context prefixes and explicit random seeds (20 comparisons in the default run). Byte equality is a useful instrumentation sanity check, not formal equivalence for all inputs, and not a standards-conformance test suite. The fixed seeds are used only for this separate validation; the measured experiments use normal randomized signing.

## Experiment 2 — rejection sampling
Use mode 2 only (ML-DSA-44): n=256, q=8380417, k=l=4, eta=2, tau=39, beta=78, gamma1=131072, gamma2=95232, omega=80, d=13. These values are taken directly from the pinned `params.h`.

For each of 10,000 completed signatures, record total signing-loop entries, rejection counts, and verification success. Generate unique messages within the experiment. Functional and byte-equivalence checks are excluded from these counts.

| Counter | Actual reference branch | Interpretation |
|---|---|---|
| reject_z | norm(z) >= gamma1 - beta | Excessive response coefficient: reject secret-dependent edge values. |
| reject_lowbits | norm(w0 - c*s2) >= gamma2 - beta (after reduction) | Preserve high-bit reconstruction and avoid secret-dependent leakage. |
| reject_ct0 | norm(c*t0) >= gamma2 | Prevent an oversized compressed-key correction. |
| reject_hint | hint weight > omega | Keep the hint representation within the permitted bound. |

These four branches are checked sequentially. A single attempt can contribute to **only the first failed check**, even if hypothetical later checks would also fail. This is not an independent measurement of each condition's marginal failure probability.

Counters must satisfy, for every successful signature:
`attempts = 1 + reject_z + reject_lowbits + reject_ct0 + reject_hint`.
All signatures are checked by the unmodified verification logic.

Overall acceptance fraction = completed signatures / all attempts.
Overall rejection fraction = rejected attempts / all attempts.
Mean attempts = all attempts / completed signatures.
First-attempt success fraction = signatures requiring exactly one attempt / completed signatures.
Rejection breakdown = failed attempts at a branch / all rejected attempts.

## Actual bundled results
The full default run completed successfully in the provided Linux environment.

- Functional test: **400/400** outcomes as expected (100 per category).
- Instrumentation validation: **20/20** signatures byte-identical.
- Experiment 2: **10,000/10,000** completed signatures verified.
- Total signing attempts: **43,270**.
- Rejected attempts: **33,270 (76.89%)**.
- Accepted attempts: **10,000 (23.11%)**.
- Mean attempts: **4.327**; median: **3**; maximum: **41**.
- First-attempt success: **23.28%**.

| First failed check | Count | % of rejected attempts |
|---|---:|---:|
| Response norm | 19,769 | 59.42% |
| Low-bit norm | 13,356 | 40.14% |
| Correction norm | 0 | 0.00% |
| Hint weight | 145 | 0.44% |

The result shows how the signer repeatedly tries fresh masking values until all existing conditions pass. In this run, response and low-bit checks account for nearly all rejections. No correction-norm failure was observed; that does not prove it is impossible or justify removing the check.

The observed mean (4.327) is more than the approximately e attempts discussed in the 2009 construction, which has a different masking domain and fewer checks. This is illustrative, not a controlled cross-version comparison. The original 2017 Dilithium paper also uses different parameter settings; do not equate our measured rates to its numerical estimates.

## Outputs
The existing full run is in `example_results/`; repeat runs write `results/`.

- `functional.csv`: individual observed versus expected outcomes.
- `attempts.csv`: one row per signature with attempt and branch counts.
- `attempt_histogram.csv`: frequency of each number of attempts.
- `rejection_breakdown.csv`: branch counts and denominator-specific fractions.
- `summary.json`: aggregate results, parameter set, provenance and compiler.
- `rejection_analysis.png`: chart with a 16+ attempts group for readability.
- `run.log`: progress and implementation validation evidence.

## Limitations and safety
This is a single-threaded educational instrumented build, never for production use. Counts can be sensitive side-channel information; the instrumented signer does not expose keys, masks or coefficients, but counters should not be exposed in deployed applications. Use disposable test keys only. The experiment does not establish unforgeability, witness indistinguishability, side-channel resistance or FIPS validation. Those require theoretical arguments and/or separate validation. Sampling only 10 keys also limits conclusions about other keys and implementations. No runtime benchmarking or cross-parameter experiments were performed.

## References
- V. Lyubashevsky, *Fiat-Shamir with Aborts: Applications to Lattice and Factoring-Based Signatures*, ASIACRYPT 2009, Sections 2–3 (https://www.iacr.org/archive/asiacrypt2009/59120596/59120596.pdf).
- L. Ducas et al., *CRYSTALS-Dilithium: A Lattice-Based Digital Signature Scheme*, IACR TCHES 2018, Sections 1, 3, 4 (https://eprint.iacr.org/2017/633).
- NIST, *Module-Lattice-Based Digital Signature Standard*, FIPS 204, 2024, Algorithms 2, 3, 7, 8 (https://csrc.nist.gov/pubs/fips/204/final).
- Upstream source: https://github.com/pq-crystals/dilithium/tree/d35ba3fe5449bee3e6d43e1f296c3ca818bd36be/ref

# KyberSlash compiled-code evidence worksheet

Use public classroom inputs and a local build of the defensive replacement. Predict the output first. For the displayed multiply-and-shift form, try the public coefficients 200, 1000 and 2497. The intermediate quotients are 0, 1 and 2. The final one-bit compression results are 0, 1 and 0 after reducing the quotients modulo 2. Use the supported domain 0–3328 and check against FIPS 203 §4.2.1, Eq. (4.7). Record the inputs and outputs independently of the browser trace.

For coefficient 2497, the product in the classroom formula is 6,658 × 1,290,168 = 8,589,938,544. Take the floor after dividing by 2³² to get 2. To keep the full product in JavaScript, use the displayed `Math.floor(product / 2 ** 32)` operation on these classroom integers. A Number right shift first reduces its operand to 32 bits and masks the shift count.

Use **Export oscilloscope summary** in Exhibit 2 to save a simulation record. Check that the record identifies the modeled operation as Kyber’s polynomial-to-message conversion (<code>poly_tomsg</code>). After one batch of 100 from the starting six pairs, predict that the summary will include pairs 79 through 106. Check that each path’s frequency counts sum to 28 and that the assigned fixed-cost path has one whole-cycle value. Keep this record with the simulation exercise. Mark physical timing “unmeasured” in the build worksheet until you have target measurements.

| Field | Record for one build |
| --- | --- |
| Source | Repository revision and function reviewed |
| Toolchain | Compiler name and full version, target triple, CPU and ABI |
| Build settings | Exact flags, optimization level, link-time optimization setting |
| Artifact | File inspected and its SHA-256 digest |
| Arithmetic | Public inputs and expected and actual results |
| Emitted code | Instructions and calls in the reviewed function and relevant callees. Record the scope and whether division was observed, absent in that scope, or inconclusive. |
| Physical timing | Target and measurement procedure, or “unmeasured”. Record the same-input A/A baseline under matched conditions. Run a benign positive control with a known timing difference to check that the measurement setup can detect it. |
| Timing-run validity | Define the expected output and the exclusion rule before collecting data. Check each trial’s result and log failed and excluded trials separately from retained samples. |

For a build with link-time optimization, inspect the final linked binary. If you have only compiler-stage output, mark emitted-code evidence for the final binary as inconclusive. Repeat the worksheet for each supported configuration. When you change optimization levels or the target, predict and then check whether the emitted code changes. A result for one artifact applies to that artifact. Arithmetic agreement and the absence of division in a reviewed path are different checks. Latency can depend on the target. Keep a timing claim open when either control fails, the trial results are invalid, or evidence is inconclusive. A clean result covers the exercised paths and conditions.

- [NIST FIPS 203, §4.2.1 Eq. (4.7)](https://csrc.nist.gov/pubs/fips/203/final) specifies the compression arithmetic.
- [KyberSlash, §5.1.1 and Table 4](https://opencryptology.org/2024/1049) report division behavior for particular targets. The browser uses assigned costs for its patched trace.

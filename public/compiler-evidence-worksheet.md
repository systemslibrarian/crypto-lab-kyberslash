# KyberSlash compiled-code evidence worksheet

Use public classroom inputs and a local build of the defensive replacement. Predict the output first. For the displayed multiply-and-shift form, try the public coefficient 200. Its one-bit compression result is 0. For coefficient 1000, the result is 1. Use the supported domain 0–3328 and check against FIPS 203 §4.2.1, Eq. (4.7). Record the inputs and outputs independently of the browser trace.

| Field | Record for one build |
| --- | --- |
| Source | Repository revision and function reviewed |
| Toolchain | Compiler name and full version, target triple, CPU and ABI |
| Build settings | Exact flags, optimization level, link-time optimization setting |
| Artifact | File inspected and its SHA-256 digest |
| Arithmetic | Public inputs and expected and actual results |
| Emitted code | Instructions and calls in the reviewed function and relevant callees. Record the scope and whether division was observed, absent in that scope, or inconclusive. |
| Physical timing | Target and measurement procedure, or “unmeasured”. Record the same-input A/A baseline under matched conditions before interpreting any difference between classes. |
| Timing-run validity | Define the expected output and the exclusion rule before collecting data. Check each trial’s result and log failed and excluded trials separately from retained samples. |

Use the linked release artifact to inspect link-time optimization builds. Repeat the worksheet for each supported configuration. When you change optimization levels or the target, predict and then check whether the emitted code changes. A result for one artifact applies to that artifact. Arithmetic agreement and the absence of division in a reviewed path are different checks. Latency can depend on the target, and a broader timing claim requires independent target evidence.

- [NIST FIPS 203, §4.2.1 Eq. (4.7)](https://csrc.nist.gov/pubs/fips/203/final) specifies the compression arithmetic.
- [KyberSlash, §5.1.1 and Table 4](https://opencryptology.org/2024/1049) report division behavior for particular targets. The browser uses assigned costs for its patched trace.

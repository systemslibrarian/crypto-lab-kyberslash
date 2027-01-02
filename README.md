# crypto-lab-kyberslash

## What It Is

Browser-based educational simulation of the KyberSlash timing attacks on ML-KEM (Kyber), based on the 2025 TCHES CHES Best Paper by Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales B. Paiva, Prasanna Ravi, and Goutam Tamvada. The demo shows how integer division by the Kyber modulus q = 3329 in the reference `poly_tomsg` and `poly_compress` functions leaks secret information through variable division timing on ARM Cortex-A7 and Cortex-M4 targets. Because JavaScript cannot measure real CPU division latency reliably, the browser uses a deterministic timing model built from the paper's own measurements instead of real clock measurements. The lab shows the vulnerable code, the upstream multiply-and-shift replacement verbatim from the pq-crystals fix commit, a live simulation that reveals a reduced teaching secret in the vulnerable model, and a patched-model control with a flat trace by design. In the **Challenge**, students write the attack themselves in Python: they recover 8 secret coefficients from simulated conversion times, and then run the same program on the patched path.

The one thing the lab refuses to hand-wave is *what actually performs the division*, because that is target-specific and it is the whole point of the paper. On the paper's headline target — a Raspberry Pi 2 (BCM2836, Cortex-A7) with gcc 8.3.0 `-Os` — **no `udiv` instruction executes at all**: gcc compiles for an ABI that does not guarantee a divide instruction, so the division becomes a call to the `__divsi3` software routine, whose cost jumps by **20 cycles at numerator 3,329**, a further **2 at 4,096** and a further **1 at 8,192** (§5.1.1). Since the numerator is `2t + 1664`, those land at coefficients **t = 833, 1216 and 3264** (§5.1.2). The Cortex-M4 (STM32F407VG) target is the one with a hardware `udiv`, whose latency is a step function of the numerator — 2 to 12 cycles across all operands, and 2 to 10 for d = 3329, where it crosses over at 1, 2¹¹, 2¹⁵, 2¹⁹, 2²³, 2²⁷, 2³¹ (Table 4) — and only the 2¹¹ = 2,048 crossover falls inside the 1,664–8,320 numerators this line can produce.

So the lab draws that causal chain on screen for whichever target is selected: a **division-cost band number line** where the target's real cost steps are colored bands, the unreachable ends of the number line are shaded out, and the current numerator lands in one band, so a learner sees the numerator's magnitude *pick* the cost; a **single-coefficient two-probe walkthrough** that hand-cranks the attack for one secret using the two probes straddling that target's biggest in-range step (`t=832`/`t=833` on Cortex-A7, `t=191`/`t=192` on Cortex-M4), the device adding the hidden `s ∈ {−1,0,+1}`, each numerator landing below or above the step, and the fast/slow truth table filling in to reveal the coefficient before the full 768-cell grid runs the same trick 768 times; and a **Barrett-reduction intuition panel** that puts the vulnerable `/ q` beside the patched `(x × 1,290,168) >> 32` and shows the same band graphic collapsing to one fixed cost, making "constant-time" mechanical rather than a slogan. Every band figure carries its own source line and states which of its numbers are illustrative. First-mention jargon (`__divsi3`, `udiv`, `poly_tomsg`, Barrett reduction) is glossed inline, and the raw `n/k/q/η/du/dv` parameters sit behind a disclosure so newcomers meet the story before the parameter dump.

## When to Use It

- Understanding why “NIST standardized” does not mean “every implementation is safe”
- Teaching timing side channels in the context of post-quantum cryptography
- Explaining constant-time programming discipline to developers deploying ML-KEM
- Comparing KyberSlash1 and KyberSlash2 as concrete examples of secret-dependent division leakage
- Understanding why verified and side-channel-audited implementations such as Cryspen and HACL* matter
- Evaluating what questions to ask about a real PQ deployment on its actual target hardware
- Use the simulation for classroom study. For a deployment, check the maintained implementation, version and backend you actually use.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-kyberslash](https://systemslibrarian.github.io/crypto-lab-kyberslash/)**

Step through a side-by-side oscilloscope where the vulnerable trace swings with secret-dependent division timing while the patched Barrett-reduction trace stays flat, then run a live attack that demonstrates inference on a reduced 768-coefficient teaching secret modeled on ML-KEM-768. Toggle between a simulated Cortex-A7 (Raspberry Pi 2, `__divsi3` software division, a 20-cycle step) and a Cortex-M4 (STM32F407VG, hardware `udiv`, a 2-cycle step) and watch the whole causal chain — thresholds, probes, bands, truth table — move to that target's real numbers.

## Challenge: Recover Secret Coefficients from Simulated Times

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-kyberslash/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program can call | What it gets |
| --- | --- |
| `oracle.info()` | the public facts of the simulated Cortex-A7, with the cost steps of the division |
| `oracle.time_vulnerable(offsets, count)` | `count` simulated times of a whole `poly_tomsg` conversion with the division |
| `oracle.time_patched(offsets, count)` | the same with Barrett reduction |

It must return a list of 8 numbers, each −1, 0 or 1: the secret coefficients.

The device adds one chosen offset to each of its 8 secret coefficients, modulo 3329. The other 248 coefficients of the polynomial are zero. The program never sees the cost of a single division, only the total of 256 divisions with their noise. It may take 640 timings per game on both paths together.

**How a game is won.** Every game takes a new secret from the lab's own key generator. All 8 coefficients must be right. An exception, a wrong request, more than 640 timings, a wrong return type or a timeout stops the run as an error and is never counted as a win.

**What to expect.**

| Program | Predicted share of won games |
| --- | --- |
| Worked solution: offsets 832 and 833 for one coefficient at a time, averages of 32 timings | at least 99.7% |
| The same program on the patched path: every conversion takes 4,128 cycles, so it returns −1 eight times | (5/16)⁸ ≈ 0.009% |
| The best constant guess, 0 eight times | (3/8)⁸ ≈ 0.04% |

The first number is a careful bound. If the noise of all 256 divisions were independent, the time of one conversion would have a standard deviation of 13.9 cycles, and an average of 32 timings would lie on the wrong side of the limit in about 1 of 7,700 cases. The noise sequence of this lab is spread more evenly, so its averages are even closer to the true value.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. All times come from the timing model in `src/timing-model.ts` and the two conversions in `src/implementations.ts`, which the exhibits use too. The rules of the game are in `src/challenge/timing-recovery.ts`. The result says nothing about a real processor or a real library. Python runs in the browser with Pyodide, which is served from this site and is loaded only when you start the first run.

**Python kit.** The panel links to `kyberslash-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python files. The native runner executes them with your local account’s permissions. Its source is in [`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **This is a simulation.** Browsers do not expose stable instruction-level timing for CPU division, so the demo uses a deterministic step model rather than real cycle counts from your machine. The *steps* are the paper's: the Cortex-M4 numbers are Table 4's absolute measured `udiv` cycle counts, and the Cortex-A7 numbers are §5.1.1's measured +20/+2/+1 jumps sitting on an invented base cost — the paper never reports `__divsi3`'s absolute cost, so that base, the measurement jitter, and the patched path's fixed cost are illustrative and are labelled as such on screen.
- **The lab resolves three secret values, not five.** ML-KEM-768 samples its secret from CBD with η1 = 2, so real coefficients lie in −2…+2. This lab collapses them to {−1, 0, +1} because two adjacent probes distinguish exactly three values; the paper's real attack instead scales the secret by attacker-chosen multipliers `û` and separates the full range. The key here is a reduced teaching toy, not a standards-conformant ML-KEM-768 secret.
- **Patch status varies by implementation and backend.** The Kyber reference code and several downstream projects published fixes on different dates. For example, [CIRCL’s KyberSlash2 advisory](https://github.com/cloudflare/circl/security/advisories/GHSA-9763-4f94-gfch) names version 1.3.7 as the fix for versions through 1.3.6. The project’s August 2025 survey describes the libraries it inspected at that time. Verify the version and build in your deployment against its maintainer’s advisory.
- **Other side channels still exist.** Timing leakage is only one class of implementation failure; cache effects, EM leakage, power analysis, speculative execution, and fault injection are separate attack surfaces.
- **CPU frequency can leak even when cycle counts match.** KyberSlash exploits division instructions that take different numbers of cycles. Hertzbleed is a different effect: changes in CPU clock speed can turn differences in power consumption into differences in elapsed time. In an [8 December 2026 preprint (IACR ePrint 2026/3259)](https://opencryptology.org/2026/3259), Yu et al. report experimental key recovery against ML-KEM’s inner public-key decryption routine with standard ciphertext compression in place. The paper leaves extension through the re-encryption check in full ML-KEM decapsulation open. This lab does not measure CPU frequency leakage.
- **Compiler behavior matters.** Modern x86_64 often rewrites division by a constant into multiplication automatically, but some build configurations such as `-Os` can reintroduce actual division on certain targets.
- **Formal verification and constant-time guarantees are different properties.** A program can be functionally correct and still leak through timing if the implementation path is not side-channel-audited.
- **Release evidence has several parts.** Check functional outputs against vectors. Inspect the binary built for the supported compiler, target, optimization and LTO settings, and record its hash. For physical timing evidence, compare matched classes and include an A/A baseline and a known-leaking positive control. Record run exclusions and correctness checks. An inconclusive result leaves the constant-time claim open.

## Real-World Usage

- The KyberSlash attacks were published as **“KyberSlash: Exploiting secret-dependent division timings in Kyber implementations”** in IACR Transactions on Cryptographic Hardware and Embedded Systems 2025, issue 2, pages 209–234 (ePrint 2024/1049), and won the CHES 2025 Best Paper Award.
- The work showed two distinct vulnerabilities: **KyberSlash1** in the underlying PKE's *decryption* via `poly_tomsg`, and **KyberSlash2** in the underlying PKE's *encryption* via `poly_compress` and `polyvec_compress`. The authors describe this specific compression leakage as information about the ciphertext that encapsulation already returns. In decapsulation, the Fujisaki–Okamoto check re-encrypts a secret-derived value and keeps the resulting comparison ciphertext internal. The paper demonstrates leakage in that path. Encapsulation still needs its own implementation review.
- On Raspberry Pi 2 hardware with ARM Cortex-A7, the paper's KyberSlash1 demo recovered a Kyber512 secret key in 10 out of 10 experiments in 2 to 4 hours, budgeted to give up after 7·2¹⁸ = 1,835,008 decapsulations (Table 1, §5.2). For KyberSlash2 on Cortex-M4 (Kyber768), the local attacker reading the target's own cycle counter needed **6,144** decapsulations and about four minutes end to end, 10 of 10 (§6.2.1); the more realistic remote attacker, timing from a second board, needed **24,576** decapsulations and about twenty minutes, also 10 of 10 (§6.2.2) — 24,576 is the figure Table 1 reports.
- Patching was not a single tidy pre-disclosure event. The pq-crystals reference code was fixed for KyberSlash1 on 1 December 2023, two weeks before Bernstein announced the issue publicly on 15 December; KyberSlash2 was reported and patched on 30 December, the day it became public. Downstream fixes started on the day of the announcement and continued for months, in the open. liboqs fixed KyberSlash1 on 15 December 2023 and KyberSlash2 on 8 January 2024; pqm4 fixed them on 20 December and 23 February. cloudflare/circl, which only had KyberSlash2, fixed it on 1 January 2024. PQClean's clean code fixed both on 25 January, kyberlib on 12 May, and PQClean's aarch64 backend on 19 September ([project survey](https://kyberslash.cr.yp.to/libraries.html)). Two libraries still carried a secret-dependent division as of the project's August 2025 survey.
- The broader lesson is the one this lab emphasizes: standardization does not remove the need for independent side-channel review on each deployment target.

Use the [compiled-code evidence worksheet](public/compiler-evidence-worksheet.md) to record build provenance and distinguish arithmetic, emitted-code, and timing evidence.

Exhibit 2 compares two models of Kyber’s polynomial-to-message conversion (<code>poly_tomsg</code>) on the same input vector. A full KEM decapsulation includes additional operations. **Export oscilloscope summary** identifies the modeled operation and saves the selected target model, the retained measurement range, and the count, mean, minimum, maximum, and frequency of each displayed whole-cycle value for both paths. The means and extrema use the underlying simulated costs before display rounding. Start a batch or switch targets to see which measurement window the next export describes.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-kyberslash
cd crypto-lab-kyberslash
npm install
npm run dev
```

## Build & Verify

```bash
npm test                          # unit tests and the Python kit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **51 unit tests**, 14 of them for the Challenge.
- **21 tests for the Python kit**, which has its own separate Python version of the timing model.
- **42 browser tests**. They run real Python in the page, and they check the panel after a finished run for accessibility problems.
- **58 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`.

`python/fixtures/timing-recovery.json` holds times that the page and the kit must both reproduce. They were computed with a separate C program, not with this lab's code.

## What You Learn In 3 Minutes

- **The bug**: a single `/ KYBER_Q` on a secret-dependent numerator inside `poly_tomsg` and `poly_compress` leaks key bits through variable division cost — a `__divsi3` software routine on the paper's Cortex-A7 build, a hardware `udiv` on Cortex-M4.
- **The fix**: replace the divide with a multiply and a shift, to remove the known divide from this model. What pq-crystals actually shipped (commit `dda29cc`, 1 December 2023) is `t <<= 1; t += 1665; t *= 80635; t >>= 28;` where `80635 = floor(2^28/3329)`; the lab's own model computes the equivalent 32-bit form `(x * (floor(2^32/q) + 1)) >> 32`, i.e. `× 1,290,168`. Both were checked to equal `floor(x / 3329)` on every numerator this line can produce.
- **What the model demonstrates**: the vulnerable timing varies with the selected model’s division cost. The patched trace is flat by design. Arithmetic equivalence confirms the same compression outputs on the covered domain. Review the compiled binary and measure the target independently before making timing or hardware assurance claims.
- **The point**: NIST standardisation is a mathematical contract; side-channel safety is a separate property and has to be audited per target. The two targets here do not even use the same *mechanism*: the Cortex-A7 build calls a software divider, the Cortex-M4 executes a hardware one, their cost steps land at completely different numerators, and `-Os` can reintroduce division on platforms x86_64 normally avoids.

## Highlights

![KyberSlash simulation: the vulnerable timing model varies, the patched model stays flat, and the reduced teaching secret is revealed.](public/poster.svg)

- **Why division leaks** — a division-cost band number line makes the invisible visible: the numerator's magnitude picks a cost band, so the clock moves with the secret. The bands are the selected target's measured steps, the unreachable numerators are shaded out, and the figure states its own source.
- **Two-probe walkthrough** — one coefficient recovered in slow motion (probes `t=832`/`t=833` on Cortex-A7, `t=191`/`t=192` on Cortex-M4, the step crossing, the fast/slow truth table) so the mass recovery reads as "the same trick 768 times."
- **Barrett in 30 seconds** — the vulnerable divide sits beside the patched multiply-and-shift, and the band graphic goes flat, because the patched model assigns one cost.
- **Flip to patched** — the same dataset on the same axes; the vulnerable signal swings and the patched signal goes flat. The signature "aha" moment.
- **Oscilloscope sample window** — the plots, means, ranges, distinct whole-cycle counts, and distribution summarize the latest 28 simulated pairs once the window fills. After the six starting pairs, running 100 more shows 28 of 106.
- **Live recovery** — 768 coefficients reconstructed one by one, with a gold pill that confirms a verified match against the generated teaching secret.
- **Two platforms** — toggle a simulated Cortex-A7 (Raspberry Pi 2) or Cortex-M4 and the mechanism itself changes: software `__divsi3` with a 20-cycle step at coefficient 833, versus hardware `udiv` with a 2-cycle step at coefficient 192. Same bug, different physics, much narrower signal.

> Want animated captures? `docs/CAPTURES.md` has exact framing instructions for an optional `flip-to-patched.gif` and `attack-progression.png`. Drop them into `docs/` to embed them here; until then the poster above and the [live demo](https://systemslibrarian.github.io/crypto-lab-kyberslash/) carry the visuals.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Kyber construction.** Joppe Bos, Léo Ducas, Eike Kiltz, Tancrède Lepoint, Vadim Lyubashevsky, John M. Schanck, Peter Schwabe, Gregor Seiler, Damien Stehlé. CRYSTALS - Kyber: A CCA-Secure Module-Lattice-Based KEM. 2018 IEEE European Symposium on Security and Privacy, pp. 353–367, 2018. [doi:10.1109/EuroSP.2018.00032](https://doi.org/10.1109/EuroSP.2018.00032). The 2018 Kyber construction paper, cited separately from the later FIPS 203 ML-KEM standard.
- **Timing attacks on public-key implementations.** Paul C. Kocher. Timing Attacks on Implementations of Diffie-Hellman, RSA, DSS, and Other Systems. Advances in Cryptology – CRYPTO ’96, Springer, pp. 104–113, 1996. [doi:10.1007/3-540-68697-5_9](https://doi.org/10.1007/3-540-68697-5_9). The 1996 paper on timing attacks against implementations of Diffie-Hellman, RSA, DSS and other systems; KyberSlash is a timing attack of the same kind on Kyber, with the division by q as the step whose running time depends on secret data.
- **The KyberSlash attacks.** Daniel J. Bernstein, Karthikeyan Bhargavan, Shivam Bhasin, Anupam Chattopadhyay, Tee Kiah Chia, Matthias J. Kannwischer, Franziskus Kiefer, Thales Bandiera Paiva, Prasanna Ravi, Goutam Tamvada. KyberSlash: Exploiting secret-dependent division timings in Kyber implementations. IACR Transactions on Cryptographic Hardware and Embedded Systems 2025(2), pp. 209–234, 2025. [doi:10.46586/tches.v2025.i2.209-234](https://doi.org/10.46586/tches.v2025.i2.209-234). The paper behind this lab: two timing vulnerabilities, KyberSlash1 and KyberSlash2, in several Kyber implementations including the official reference code, with secret keys recovered on a Raspberry Pi 2 (Arm Cortex-A7) and an Arm Cortex-M4, plus a Valgrind patch that finds variable-time instructions on secret data; Exhibits 1 to 3 and the Challenge model its division timings on a reduced teaching secret.
- **Side-channel attacks on CCA-secure lattice KEMs.** Prasanna Ravi, Sujoy Sinha Roy, Anupam Chattopadhyay, Shivam Bhasin. Generic Side-channel attacks on CCA-secure lattice-based PKE and KEMs. IACR Transactions on Cryptographic Hardware and Embedded Systems 2020(3), pp. 307–335, 2020. [doi:10.46586/tches.v2020.i3.307-335](https://doi.org/10.46586/tches.v2020.i3.307-335). Shows how electromagnetic leakage from decapsulation gives a plaintext-checking oracle, which reveals information about the decryption result that an IND-CCA KEM normally hides, and uses chosen ciphertexts to recover the complete secret keys of six lattice-based schemes on an Arm Cortex-M4 within minutes; KyberSlash1 also chooses ciphertexts and watches decryption through a side channel, in its case the running time of poly_tomsg.
- **Side-channel attack on Barrett reduction in Kyber.** Bo-Yeon Sim, Aesun Park, Dong-Guk Han. Chosen-Ciphertext Clustering Attack on CRYSTALS-KYBER Using the Side-Channel Leakage of Barrett Reduction. IEEE Internet of Things Journal 9(21), pp. 21382–21397, 2022. [doi:10.1109/jiot.2022.3179683](https://doi.org/10.1109/jiot.2022.3179683). Recovers an entire Kyber secret key on an Arm Cortex-M4 from the side-channel leakage of Barrett reduction during decapsulation, with six chosen ciphertexts for Kyber512 and Kyber768; Barrett reduction is also the lab's patched path, and a fix for the division timing is not a fix for every side channel.
- **Hertzbleed frequency side channel.** Yingchen Wang, Riccardo Paccagnella, Elizabeth Tang He, Hovav Shacham, Christopher W. Fletcher, David Kohlbrenner. Hertzbleed: Turning Power Side-Channel Attacks Into Remote Timing Attacks on x86. IEEE Micro 43(4), pp. 19–27, 2023. [doi:10.1109/mm.2023.3274619](https://doi.org/10.1109/mm.2023.3274619). Shows that, under certain conditions, the dynamic frequency scaling of modern x86 CPUs depends on power consumption and so on data, which turns power side channels into remote timing attacks, with full key extraction from a constant-time implementation of supersingular isogeny key encapsulation: the effect behind Exhibit 5's note that code taking the same number of cycles can still take different amounts of time.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Lattice Fault](https://systemslibrarian.github.io/crypto-lab-lattice-fault/)
- [Kyber Vault](https://systemslibrarian.github.io/crypto-lab-kyber-vault/)
- [HQC Timing](https://systemslibrarian.github.io/crypto-lab-hqc-timing/)
- [Ciphertext Mirror](https://systemslibrarian.github.io/crypto-lab-ciphertext-mirror/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
